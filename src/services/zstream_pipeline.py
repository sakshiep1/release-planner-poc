"""Z-Stream pipeline: stage registry, gating rules, and run orchestration."""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.sse import sse_broker
from src.models.zstream import ZStreamRun, ZStreamStage
from src.services.script_runner import run_script

logger = logging.getLogger(__name__)

# Stage status values
NOT_STARTED = "not_started"
RUNNING = "running"
COMPLETED = "completed"
FAILED = "failed"
SKIPPED = "skipped"

TERMINAL_OK = (COMPLETED, SKIPPED)


@dataclass(frozen=True)
class StageDef:
    key: str
    title: str
    kind: str  # "form" | "script" | "ui" | "manual" | "group"
    order: int
    script_key: str = ""
    # sub_stages entries: (sub_key, title, script_key)
    sub_stages: tuple[tuple[str, str, str], ...] = field(default_factory=tuple)
    # Optional stages never block later stages and are not numbered.
    optional: bool = False


STAGES: tuple[StageDef, ...] = (
    # Discovery first: the rebase check is what tells you which cert-manager
    # and istio-csr versions this z-stream targets, so it runs before the
    # tracker is filled in and before CVEs are picked.
    StageDef(
        "rebase_check",
        "Rebase Check",
        "script",
        0,
        optional=True,
        script_key="rebase_check",
    ),
    StageDef("create_tracker", "Release Tracker", "form", 1),
    # Select the CVEs for this release and, in the same place, run the
    # analysis that buckets them and produces the chai-bot prompt.
    StageDef(
        "cve_selection",
        "Select & Analyze CVEs",
        "ui",
        2,
        script_key="cve_analysis",
    ),
    # release-state.yaml — the file every ART script is driven by.
    StageDef("release_yaml", "release-state.yaml", "ui", 3, script_key="validate_state"),
    # Version bump: rebase_automation.sh makes the content edits locally
    # (deps, Makefile, CSV), then bump-operator-version.sh opens the PR.
    StageDef(
        "version_bump",
        "Version Bump",
        "group",
        4,
        sub_stages=(
            ("dry_run", "Dry-run bump", "rebase_automation"),
            ("apply", "Apply bump", "rebase_automation"),
            ("pr", "Open version PR", "version_bump"),
        ),
    ),
    StageDef(
        "art_prep",
        "ART Prep Checks",
        "group",
        5,
        sub_stages=(
            ("art_files", "Check ART files", "art_files"),
            ("ocp_build_data", "Check ocp-build-data", "ocp_build_data"),
        ),
    ),
    StageDef("art_handoff", "Handoff to ART", "manual", 6),
    StageDef("art_stage_builds", "ART Build & Stage", "manual", 7),
    # run-qe.sh does verify -> CVE compare -> upgrade -> e2e in one pass.
    StageDef("qe_validation", "QE Validation", "script", 8, script_key="qe"),
    StageDef(
        "shipment_mr", "Shipment MR Check", "script", 9, script_key="shipment_mr"
    ),
    StageDef("prod", "Production Release", "manual", 10),
)

OPTIONAL_STAGE_KEYS = frozenset(s.key for s in STAGES if s.optional)

STAGE_BY_KEY: dict[str, StageDef] = {s.key: s for s in STAGES}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def script_key_for(sdef: StageDef, sub_key: str = "") -> str:
    """Resolve the script registry key for a stage or QE sub-stage."""
    if sdef.kind == "group":
        return next((sk for sub, _t, sk in sdef.sub_stages if sub == sub_key), "")
    return sdef.script_key


def stage_rows_for_new_run(run_id: str) -> list[ZStreamStage]:
    """Materialize every stage (and QE sub-stage) for a new run."""
    rows: list[ZStreamStage] = []
    for sdef in STAGES:
        if sdef.kind == "group":
            for idx, (sub_key, _title, _script) in enumerate(sdef.sub_stages):
                rows.append(
                    ZStreamStage(
                        run_id=run_id,
                        stage_key=sdef.key,
                        sub_key=sub_key,
                        order=sdef.order * 10 + idx,
                        status=NOT_STARTED,
                    )
                )
        else:
            # Stage 0 is satisfied by the act of creating the run.
            done = sdef.key == "create_tracker"
            rows.append(
                ZStreamStage(
                    run_id=run_id,
                    stage_key=sdef.key,
                    sub_key="",
                    order=sdef.order * 10,
                    status=COMPLETED if done else NOT_STARTED,
                    started_at=_now() if done else None,
                    completed_at=_now() if done else None,
                )
            )
    return rows


def derive_defaults(version: str, branch_name: str = "") -> dict:
    """Derive channel / CSV / replaces metadata from an x.y.z product version."""
    parts = version.strip().lstrip("v").split(".")
    out: dict[str, str] = {}
    if len(parts) >= 2:
        minor = f"{parts[0]}.{parts[1]}"
        out["channel"] = f"stable-v{minor}"
        out["branch_name"] = branch_name or f"cert-manager-{minor}"
    out["csv_name"] = f"cert-manager-operator.v{version}"
    if len(parts) == 3 and parts[2].isdigit() and int(parts[2]) > 0:
        prev = f"{parts[0]}.{parts[1]}.{int(parts[2]) - 1}"
        out["previous_version"] = prev
        out["replaces_csv"] = f"cert-manager-operator.v{prev}"
    return out


async def get_run(db: AsyncSession, version: str) -> ZStreamRun | None:
    result = await db.execute(select(ZStreamRun).where(ZStreamRun.version == version))
    return result.scalar_one_or_none()


async def get_stages(db: AsyncSession, run_id: str) -> list[ZStreamStage]:
    result = await db.execute(
        select(ZStreamStage).where(ZStreamStage.run_id == run_id).order_by(ZStreamStage.order)
    )
    stages = list(result.scalars().all())

    # Drop stages removed from the registry (e.g. cve_analysis was merged
    # into cve_selection) so old runs don't show orphaned steps.
    valid_keys = {s.key for s in STAGES}
    stale = [s for s in stages if s.stage_key not in valid_keys]
    for s in stale:
        await db.delete(s)
    if stale:
        stages = [s for s in stages if s.stage_key in valid_keys]

    # Backfill stages added to the registry after this run was created, and
    # keep orders in sync so gating stays correct across upgrades.
    existing = {(s.stage_key, s.sub_key) for s in stages}
    added = bool(stale)
    for row in stage_rows_for_new_run(run_id):
        if (row.stage_key, row.sub_key) not in existing:
            # A newly introduced stage starts fresh, even mid-pipeline.
            if row.stage_key != "create_tracker":
                row.status = NOT_STARTED
                row.started_at = None
                row.completed_at = None
            db.add(row)
            stages.append(row)
            added = True

    expected_order = {
        (r.stage_key, r.sub_key): r.order for r in stage_rows_for_new_run(run_id)
    }
    for s in stages:
        want = expected_order.get((s.stage_key, s.sub_key))
        if want is not None and s.order != want:
            s.order = want
            added = True

    if added:
        await db.commit()
        stages.sort(key=lambda s: s.order)
    return stages


async def set_selected_cves(
    db: AsyncSession,
    run: ZStreamRun,
    cve_ids: list[str],
    mark_completed: bool,
    jql: str | None = None,
) -> ZStreamStage | None:
    """Persist the CVEs chosen for this release and update the stage status."""
    run.selected_cve_ids_json = json.dumps(sorted(set(cve_ids)))
    if jql is not None:
        run.cve_jql = jql
    run.updated_at = _now()

    target = None
    for s in await get_stages(db, run.id):
        if s.stage_key == "cve_selection":
            target = s
            if mark_completed and cve_ids:
                s.status = COMPLETED
                s.started_at = s.started_at or _now()
                s.completed_at = _now()
            elif not cve_ids:
                s.status = NOT_STARTED
                s.completed_at = None
            break

    await db.commit()
    return target


async def create_run(db: AsyncSession, data: dict) -> ZStreamRun:
    """Create a run plus its stage rows. Raises ValueError if the version exists."""
    version = data["version"].strip()
    if await get_run(db, version) is not None:
        raise ValueError(f"A z-stream run for version '{version}' already exists")

    run = ZStreamRun(
        version=version,
        branch_name=data.get("branch_name", ""),
        previous_version=data.get("previous_version", ""),
        channel=data.get("channel", ""),
        csv_name=data.get("csv_name", ""),
        replaces_csv=data.get("replaces_csv", ""),
        upstream_version=data.get("upstream_version", ""),
        istio_csr_version=data.get("istio_csr_version", ""),
        ocp_versions_json=json.dumps(data.get("ocp_versions", [])),
        target_date=data.get("target_date"),
        jira_key=data.get("jira_key", ""),
        notes=data.get("notes", ""),
    )
    db.add(run)
    try:
        await db.flush()
    except IntegrityError:
        # Concurrent create on the unique version column (cf. branches.py sync)
        await db.rollback()
        raise ValueError(f"A z-stream run for version '{version}' already exists")

    for row in stage_rows_for_new_run(run.id):
        db.add(row)
    await db.commit()
    await db.refresh(run)
    logger.info("Created z-stream run %s (%s)", version, run.id)
    return run


def is_unlocked(stage: ZStreamStage, all_stages: list[ZStreamStage]) -> bool:
    """A stage unlocks once every required lower-order stage is done.

    Optional stages (the rebase pre-flight) are always unlocked and never
    block anything downstream.
    """
    if stage.stage_key in OPTIONAL_STAGE_KEYS:
        return True
    return all(
        other.status in TERMINAL_OK
        for other in all_stages
        if other.order < stage.order and other.stage_key not in OPTIONAL_STAGE_KEYS
    )


def build_script_args(
    run: ZStreamRun, stage: ZStreamStage, extra_args: list[str] | None = None
) -> list[str]:
    """Build the CLI arguments for one stage's script.

    The ART scripts are state-driven (`--state releases/<id>/release-state.yaml`)
    and each takes its own flags; only the CVE analysis uses the older
    --version/--branch style.
    """
    from src.core.config import get_settings
    from src.services.release_state import state_path

    extra = list(extra_args or [])
    key = stage.stage_key
    sub = stage.sub_key
    cfg = get_settings().zstream
    repo_dirs = cfg.repo_dirs or {}
    state = str(state_path(run.version))

    def safe(*flags: str) -> list[str]:
        """Add a script's dry-run flags unless the caller already passed them."""
        if not cfg.safe_mode:
            return []
        return [f for f in flags if f not in extra]

    # rebase_automation.sh is env-var driven and runs inside the operator repo.
    # Read-only discovery against the configured upstream/downstream repos.
    if key == "rebase_check":
        from src.core.config import _CONFIG_PATH

        args = ["--config", str(_CONFIG_PATH)]
        if run.branch_name:
            args += ["--branch", run.branch_name]
        return args + extra

    # rebase_automation.sh does the local version edits (deps, Makefile, CSV).
    if key == "version_bump" and sub in ("dry_run", "apply"):
        args = []
        if sub == "dry_run" or cfg.safe_mode:
            args.append("--dry-run")
        if cfg.safe_mode:
            args.append("--skip-commit")
        # Honour a caller-supplied --step N (the script runs all 4 by default).
        return args + extra

    # CVE analysis is dashboard-owned and works on the selected CVEs.
    if key == "cve_selection":
        selected = json.loads(run.selected_cve_ids_json or "[]")
        args = [
            "--version", run.version,
            "--branch", run.branch_name,
            "--jira-key", run.jira_key,
            "--channel", run.channel,
        ]
        if selected:
            args += ["--cve-ids", ",".join(selected)]
        return args + extra

    # validate-release-state.sh takes positional file paths, not --state.
    if key == "release_yaml":
        return [state] + extra

    args = ["--state", state]

    if key == "art_prep":
        if sub == "art_files":
            operator = repo_dirs.get("cert-manager-operator")
            if operator:
                args += ["--repo-dir", f"cert-manager-operator={operator}"]
        elif sub == "ocp_build_data":
            obd = repo_dirs.get("ocp-build-data")
            if obd:
                args += ["--obd-dir", obd]

    elif key == "version_bump" and sub == "pr":
        operator = repo_dirs.get("cert-manager-operator")
        if operator:
            args += ["--repo-dir", operator]
        # Never push a branch or open a PR while safe mode is on.
        args += safe("--dry-run")

    elif key == "qe_validation":
        release_repo = repo_dirs.get("cert-manager-operator-release")
        operator = repo_dirs.get("cert-manager-operator")
        if release_repo:
            args += ["--release-repo", release_repo]
        if operator:
            args += ["--operator-repo", operator]
        args += safe("--dry-run")

    elif key == "shipment_mr":
        args += safe("--dry-run")

    return args + extra


def build_script_env(run: ZStreamRun, stage: ZStreamStage) -> tuple[dict, str | None]:
    """Env vars and working directory for a stage's script.

    rebase_automation.sh (PR #445) takes NEW_*/OLD_* version env vars and must
    run inside the cert-manager-operator checkout.
    """
    from src.core.config import get_settings

    # Only rebase_automation.sh needs the NEW_/OLD_ env vars and the operator
    # checkout as its working directory.
    if stage.stage_key != "version_bump" or stage.sub_key not in ("dry_run", "apply"):
        return {}, None

    repo = get_settings().zstream.repo_dirs.get("cert-manager-operator") or None

    def bare(value: str | None) -> str:
        """The script validates X.Y.Z semver, so strip any leading 'v'."""
        return (value or "").strip().lstrip("v")

    # OLD_* are optional — the script auto-detects them from the Makefile
    # when left unset, so only send what the user actually provided.
    env = {
        "NEW_BUNDLE_VERSION": bare(run.version),
        "NEW_CERT_MANAGER_VERSION": bare(run.upstream_version),
        "NEW_ISTIO_CSR_VERSION": bare(run.istio_csr_version),
        "OLD_BUNDLE_VERSION": bare(run.previous_version),
        "OLD_CERT_MANAGER_VERSION": bare(run.previous_upstream_version),
        "OLD_ISTIO_CSR_VERSION": bare(run.previous_istio_csr_version),
    }
    return {k: v for k, v in env.items() if v}, repo


async def _publish_progress(run: ZStreamRun, stage: ZStreamStage) -> None:
    await sse_broker.publish(
        "zstream_progress",
        {
            "version": run.version,
            "stage_key": stage.stage_key,
            "sub_key": stage.sub_key,
            "status": stage.status,
            "exit_code": stage.exit_code,
        },
        channel=f"zstream:{run.version}",
    )


async def execute_stage(
    db: AsyncSession,
    run: ZStreamRun,
    stage: ZStreamStage,
    extra_args: list[str] | None = None,
) -> ZStreamStage:
    """Run a script-backed stage and persist its result."""
    sdef = STAGE_BY_KEY[stage.stage_key]

    stage.status = RUNNING
    stage.started_at = _now()
    stage.completed_at = None
    stage.exit_code = None
    stage.log_text = ""
    await db.commit()
    await _publish_progress(run, stage)

    args = build_script_args(run, stage, extra_args)
    env_extra, cwd = build_script_env(run, stage)

    result = await run_script(
        script_key=script_key_for(sdef, stage.sub_key),
        args=args,
        stage_key=stage.stage_key,
        sub_key=stage.sub_key,
        version=run.version,
        env_extra=env_extra,
        cwd=cwd,
    )

    stage.exit_code = result["exit_code"]
    stage.log_text = result["log"]
    stage.status = COMPLETED if result["exit_code"] == 0 else FAILED
    stage.completed_at = _now()

    artifacts = dict(result["artifacts"])
    # rebase_automation.sh has no ::artifact:: support, so derive a structured
    # summary from its tagged log output. The check sub-stage emits real
    # artifacts and must not be parsed.
    if stage.stage_key == "version_bump" and stage.sub_key in ("dry_run", "apply"):
        from src.services.rebase_parser import parse_rebase_log

        artifacts.update(parse_rebase_log(result["log"]))

    if artifacts:
        stage.artifacts_json = json.dumps(artifacts)

    if stage.status == COMPLETED:
        await _apply_post_stage_effects(db, run, stage, artifacts)

    run.updated_at = _now()
    await db.commit()
    await _publish_progress(run, stage)
    return stage


async def _apply_post_stage_effects(
    db: AsyncSession,
    run: ZStreamRun,
    stage: ZStreamStage,
    artifacts: dict,
) -> None:
    """Cross-stage side effects applied after a stage succeeds.

    A landed rebase PR can fix existing CVEs or pull in new ones, so the CVE
    analysis is invalidated and must be re-run before the pipeline continues.
    """
    # The rebase check discovers the component versions for this z-stream;
    # seed the tracker with them so they are entered exactly once.
    if stage.stage_key == "rebase_check":
        before = (run.upstream_version, run.istio_csr_version)
        for comp in artifacts.get("components") or []:
            if not isinstance(comp, dict):
                continue
            name = comp.get("name", "")
            latest = (comp.get("latest") or "").lstrip("v")
            current = (comp.get("current") or "").lstrip("v")
            if name == "cert-manager":
                run.upstream_version = latest or run.upstream_version
                run.previous_upstream_version = (
                    current or run.previous_upstream_version
                )
            elif name == "istio-csr":
                run.istio_csr_version = latest or run.istio_csr_version
                run.previous_istio_csr_version = (
                    current or run.previous_istio_csr_version
                )
        logger.info("Seeded %s versions from the rebase check", run.version)
        # New component versions invalidate an existing CVE analysis.
        if before != (run.upstream_version, run.istio_csr_version) and any(
            s.stage_key == "cve_selection" and s.status in TERMINAL_OK
            for s in await get_stages(db, run.id)
        ):
            run.cve_recheck_pending = True
            for other in await get_stages(db, run.id):
                if other.stage_key == "cve_selection":
                    other.status = NOT_STARTED
                    other.completed_at = None
                    other.exit_code = None
            logger.info("Versions changed for %s — reset CVE analysis", run.version)
        return

    # The analysis script returns the chai-bot prompt to paste into Slack.
    if stage.stage_key == "cve_selection":
        prompt = artifacts.get("chaibot_prompt") or artifacts.get("prompt")
        if isinstance(prompt, str) and prompt.strip():
            run.chaibot_prompt = prompt
            logger.info("Stored chai-bot prompt for %s", run.version)
        return

    return


async def clear_cve_recheck(db: AsyncSession, run: ZStreamRun) -> None:
    """Acknowledge the post-rebase CVE re-check."""
    run.cve_recheck_pending = False
    run.updated_at = _now()
    await db.commit()
