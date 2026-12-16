"""Z-Stream pipeline: stage registry, gating rules, and run orchestration."""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.sse import sse_broker
from src.models.branch import ReleaseBranch
from src.models.cve import CVEEntry
from src.models.fix import BranchCVE, FixType
from src.models.zstream import ZStreamRun, ZStreamStage
from src.services.script_runner import run_script

logger = logging.getLogger(__name__)

# zstream-cve-triage bucket -> CVE Matrix FixType, kept in lockstep with
# automation/skills/zstream-cve-triage/SKILL.md's own taxonomy table.
BUCKET_TO_FIX_TYPE: dict[str, FixType] = {
    "version-bump": FixType.VERSION_BUMP,
    "trivial-backport": FixType.TRIVIAL_BACKPORT,
    "non-trivial-backport": FixType.NON_TRIVIAL_BACKPORT,
    "needs-secondary-review": FixType.NEEDS_REVIEW,
    "no-chai-bot-analysis": FixType.NEEDS_REVIEW,
    # legacy key from runs triaged before the bucket was split/renamed
    "needs-review": FixType.NEEDS_REVIEW,
    "not-affected": FixType.NOT_APPLICABLE,
}

# Stage status values
NOT_STARTED = "not_started"
RUNNING = "running"
COMPLETED = "completed"
FAILED = "failed"
SKIPPED = "skipped"

TERMINAL_OK = (COMPLETED, SKIPPED)

# Run status values. A run stays "in_progress" until its final Production
# Release stage is completed. Production-complete runs are a shipped-release
# record: the API refuses to delete them (see the DELETE /runs endpoint).
IN_PROGRESS = "in_progress"
PRODUCTION_COMPLETE = "production_complete"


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
    # Extra action rows on a non-group stage: (sub_key, title, script_key).
    # Used for the per-component "Raise rebase PR" buttons on the rebase check.
    actions: tuple[tuple[str, str, str], ...] = field(default_factory=tuple)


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
        # rebase-operand.sh: merge the upstream patch tag into the operand
        # fork's release-X.Y and open the PR (jetstack-cert-manager#53 style).
        # "jetstack" (not "cert-manager") names the jetstack-cert-manager
        # fork component — matches versions.jetstack-cert-manager in the
        # release-state schema and avoids confusion with the operator /
        # istio-csr / trust-manager components, which also say "cert-manager".
        actions=(
            ("pr_jetstack", "Rebase PR · jetstack", "rebase_pr"),
            ("pr_istio-csr", "Rebase PR · istio-csr", "rebase_pr"),
        ),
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
    # Version bump: bump-operator-version.sh ("pr") branches from the release
    # branch, bumps the operator version and opens the PR on its own.
    # sync-operand-deps.sh ("sync_deps_<component>") is the one step that
    # bridges Step 0's operand fork rebase and "Open version PR": it refreshes
    # go.mod/go.sum/vendor on the operator repo for the component Step 0
    # rebased. It is optional — most z-streams (CVE-only, no operand version
    # change) never need it.
    StageDef(
        "version_bump",
        "Version Bump",
        "group",
        4,
        sub_stages=(
            ("sync_deps_jetstack", "Sync deps · jetstack", "sync_operand_deps"),
            ("sync_deps_istio-csr", "Sync deps · istio-csr", "sync_operand_deps"),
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
    # QE is split into sequential sub-steps driven by the QE form. CVE compare
    # must pass before verify unlocks (order-based gating via is_unlocked).
    # Upgrade-path and e2e run only on the FIRST OCP version (AWS cluster) and
    # the LAST OCP version (GCP cluster); each cluster's e2e unlocks after its
    # own upgrade (see GATE_EXEMPT), so the two clusters can run in parallel.
    StageDef(
        "qe_validation",
        "QE Validation",
        "group",
        8,
        sub_stages=(
            ("cve_compare", "1 · Compare CVEs", "cve_compare"),
            ("verify", "2 · Verify staged release", "verify_staged"),
            ("upgrade_first", "3 · Upgrade path — first OCP (AWS)", "upgrade_path"),
            ("upgrade_last", "4 · Upgrade path — last OCP (GCP)", "upgrade_path"),
            ("e2e_first", "5 · e2e — AWS", "e2e"),
            ("e2e_last", "6 · e2e — GCP", "e2e"),
        ),
    ),
    StageDef(
        "shipment_mr", "Shipment MR Check", "script", 9, script_key="shipment_mr"
    ),
    StageDef("prod", "Production Release", "manual", 10),
)

OPTIONAL_STAGE_KEYS = frozenset(s.key for s in STAGES if s.optional)

# QE Validation sub-stages are always runnable for testing: they are read-only,
# --state-driven scripts whose inputs live in release-state.yaml (not in the
# earlier phases' tracker status). Their numbered order in the panel is a
# suggested sequence, not a hard gate.
ALWAYS_UNLOCKED: frozenset[tuple[str, str]] = frozenset(
    {
        ("qe_validation", "cve_compare"),
        ("qe_validation", "verify"),
        ("qe_validation", "upgrade_first"),
        ("qe_validation", "upgrade_last"),
        ("qe_validation", "e2e_first"),
        ("qe_validation", "e2e_last"),
    }
)

# sync-operand-deps.sh is only needed for an operand rebase. The version PR
# (bump-operator-version.sh) works from the release branch on its own, so it
# never blocks the PR step or anything after it.
OPTIONAL_SUB_STAGES = frozenset({
    ("version_bump", "sync_deps_jetstack"),
    ("version_bump", "sync_deps_istio-csr"),
})

STAGE_BY_KEY: dict[str, StageDef] = {s.key: s for s in STAGES}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def script_key_for(sdef: StageDef, sub_key: str = "") -> str:
    """Resolve the script registry key for a stage or QE sub-stage."""
    if sdef.kind == "group":
        return next((sk for sub, _t, sk in sdef.sub_stages if sub == sub_key), "")
    if sub_key:
        return next((sk for sub, _t, sk in sdef.actions if sub == sub_key), "")
    return sdef.script_key


def stage_title(sdef: StageDef, sub_key: str = "") -> str:
    """Display title for a stage row (group sub-stage or action row)."""
    for sub, title, _sk in (*sdef.sub_stages, *sdef.actions):
        if sub_key and sub == sub_key:
            return title
    return sdef.title


# Fork repo (repo_dirs key) for each rebase-PR component.
REBASE_PR_REPOS: dict[str, str] = {
    "jetstack": "jetstack-cert-manager",
    "istio-csr": "cert-manager-istio-csr",
}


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
            for idx, (sub_key, _title, _script) in enumerate(sdef.actions):
                rows.append(
                    ZStreamStage(
                        run_id=run_id,
                        stage_key=sdef.key,
                        sub_key=sub_key,
                        order=sdef.order * 10 + 1 + idx,
                        status=NOT_STARTED,
                    )
                )
    return rows


def derive_defaults(version: str, branch_name: str = "") -> dict:
    """Derive channel / CSV / replaces metadata from an x.y.z product version."""
    parts = version.strip().lstrip("v").split(".")
    out: dict[str, str] = {}
    # Only derive a minor line from a version with a real X.Y — a partial
    # version typed into the form ("1.", "1.1") must never pin a bogus
    # branch like cert-manager-1. on the run.
    if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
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

    # Drop stages no longer in the registry so old runs don't show orphaned
    # steps. This covers both removed stage_keys (e.g. cve_analysis was merged
    # into cve_selection, and the version_bump dry-run/apply steps were retired
    # with rebase_automation.sh) and a stage that changed shape — e.g.
    # qe_validation went from a single script row (sub_key="") to a group with
    # sub-stages, so the old empty row must go.
    expected_pairs = {
        (r.stage_key, r.sub_key) for r in stage_rows_for_new_run(run_id)
    }
    stale = [s for s in stages if (s.stage_key, s.sub_key) not in expected_pairs]
    for s in stale:
        await db.delete(s)
    if stale:
        stale_ids = {s.id for s in stale}
        stages = [s for s in stages if s.id not in stale_ids]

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
    if (stage.stage_key, stage.sub_key) in ALWAYS_UNLOCKED:
        return True
    return all(
        other.status in TERMINAL_OK
        for other in all_stages
        if other.order < stage.order
        and other.stage_key not in OPTIONAL_STAGE_KEYS
        and (other.stage_key, other.sub_key) not in OPTIONAL_SUB_STAGES
    )


def is_production_complete(run: ZStreamRun, stages: list[ZStreamStage]) -> bool:
    """True once the run shipped: the final Production Release stage completed.

    The prod stage status is checked directly as well as the run status, so
    runs completed before the status field was tracked are still protected.
    """
    if run.status == PRODUCTION_COMPLETE:
        return True
    return any(s.stage_key == "prod" and s.status == COMPLETED for s in stages)


def operand_branch(run: ZStreamRun) -> str:
    """Operand fork release branch: cert-manager-1.20 -> release-1.20."""
    name = (run.branch_name or "").strip()
    if name.startswith("cert-manager-"):
        return "release-" + name[len("cert-manager-"):]
    parts = (run.version or "").lstrip("v").split(".")
    return f"release-{parts[0]}.{parts[1]}" if len(parts) >= 2 else ""


def rebase_target(run: ZStreamRun, component: str) -> str:
    """Z-stream rebase target for a component, from the run's tracker fields.

    Only returned when it is a newer patch on the same X.Y line as the pinned
    version recorded by the rebase check.
    """
    if component == "jetstack":
        new, cur = run.upstream_version, run.previous_upstream_version
    elif component == "istio-csr":
        new, cur = run.istio_csr_version, run.previous_istio_csr_version
    else:
        return ""
    new = (new or "").strip().lstrip("v")
    cur = (cur or "").strip().lstrip("v")
    if not new or not cur or new == cur or _xy(new) != _xy(cur):
        return ""
    return new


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

    # Read-only discovery against the configured upstream/downstream repos.
    # Raise rebase PR: rebase-operand.sh for one component, target taken from
    # the last rebase check (never a different minor — enforced again by the
    # script itself).
    if key == "rebase_check" and sub.startswith("pr_"):
        component = sub[len("pr_"):]
        target = rebase_target(run, component)
        args = ["--component", component]
        if target:
            args += ["--to", f"v{target}"]
        repo = repo_dirs.get(REBASE_PR_REPOS.get(component, ""), "")
        if repo:
            args += ["--repo-dir", repo]
        base = operand_branch(run)
        if base:
            args += ["--base-branch", base]
        if run.jira_key:
            args += ["--jira", run.jira_key]
        if run.version:
            args += ["--operator-version", run.version.lstrip("v")]
        if cfg.fork_remote:
            args += ["--push-remote", cfg.fork_remote]
        return args + safe("--dry-run") + extra

    if key == "rebase_check":
        from src.core.config import _CONFIG_PATH

        args = ["--config", str(_CONFIG_PATH)]
        if run.branch_name:
            args += ["--branch", run.branch_name]
        return args + extra

    # sync-operand-deps.sh: refresh go.mod/go.sum/vendor on the operator repo
    # for one operand, after Step 0's rebase merged into that operand's fork.
    # Target comes from the same rebase-check fields the rebase-PR action
    # uses, so it is always the same z-stream-safe (same X.Y line) version.
    if key == "version_bump" and sub.startswith("sync_deps_"):
        component = sub[len("sync_deps_"):]
        target = rebase_target(run, component)
        args = ["--component", component]
        if target:
            args += ["--to", f"v{target}"]
        operator = repo_dirs.get("cert-manager-operator")
        if operator:
            args += ["--repo-dir", operator]
        if run.branch_name:
            args += ["--operator-branch", run.branch_name]
        if run.jira_key:
            args += ["--jira", run.jira_key]
        if cfg.fork_remote:
            args += ["--push-remote", cfg.fork_remote]
        return args + safe("--dry-run") + extra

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
        # Never push a branch or open a PR while safe mode is on. The tag
        # check needs skopeo + a registry login, so it is skipped in safe mode
        # too; a real run (safe_mode: false) always runs it.
        args += safe("--dry-run", "--skip-tag-check")

    elif key == "qe_validation":
        # cve_compare and verify are read-only (they pull images and read the
        # staged registry; nothing is pushed), so they run for real even in
        # safe mode. compare-release-cves.sh and verify-release.sh are both
        # --state driven.
        if sub == "cve_compare":
            return ["--state", state] + extra
        if sub == "verify":
            qe_args = ["--state", state]
            release_repo = repo_dirs.get("cert-manager-operator-release")
            if release_repo:
                qe_args += ["--release-repo", release_repo]
            return qe_args + extra
        if sub in ("upgrade_first", "upgrade_last", "e2e_first", "e2e_last"):
            return _qe_cluster_args(run, sub, state) + extra

    elif key == "shipment_mr":
        args += safe("--dry-run")

    return args + extra


def _ocp_sort_key(ocp: str) -> tuple[int, ...]:
    """'4.18' -> (4, 18) for ordering qe.clusters rows."""
    out: list[int] = []
    for part in str(ocp).strip().split("."):
        num = ""
        for ch in part:
            if ch.isdigit():
                num += ch
            else:
                break
        out.append(int(num) if num else 0)
    return tuple(out)


def _qe_cluster_args(run: ZStreamRun, sub: str, state: str) -> list[str]:
    """Args for one cluster's upgrade-path / e2e sub-stage.

    Reads qe.clusters from release-state.yaml, sorts by OCP version, and picks
    the FIRST (AWS) and LAST (GCP) cluster — the two QE clusters for a
    z-stream, per the release flow. Kubeconfig/platform come from the same
    rows (pasted there by the user).
    """
    import yaml

    from src.core.config import get_settings
    from src.services.release_state import read_state

    cfg = get_settings().zstream
    repo_dirs = cfg.repo_dirs or {}

    text = read_state(run.version)
    data = yaml.safe_load(text) if text else {}
    if not isinstance(data, dict):
        raise ValueError(f"release-state.yaml unreadable for {run.version}")
    qe = data.get("qe") if isinstance(data.get("qe"), dict) else {}
    clusters = [
        c for c in qe.get("clusters") or []
        if isinstance(c, dict) and str(c.get("ocp_version") or "").strip()
    ]
    if len(clusters) < 2:
        raise ValueError(
            "qe.clusters needs at least two entries (first OCP + last OCP) in "
            "release-state.yaml — paste the cluster rows first"
        )
    clusters.sort(key=lambda c: _ocp_sort_key(str(c["ocp_version"])))
    first, last = clusters[0], clusters[-1]
    cluster = first if sub.endswith("_first") else last
    ocp = str(cluster["ocp_version"]).strip()
    kubeconfig = str(cluster.get("kubeconfig") or "").strip()
    index_image = str(cluster.get("staged_index_image") or "").strip()
    if not kubeconfig:
        raise ValueError(
            f"no kubeconfig for OCP {ocp} in release-state.yaml qe.clusters — "
            "paste the cluster kubeconfig path first"
        )
    channel = str(qe.get("channel") or run.channel or "").strip()

    if sub.startswith("upgrade_"):
        if not index_image:
            raise ValueError(f"no staged_index_image for OCP {ocp} in qe.clusters")
        # The temp catalog (bundle + channel entry for the new version) is
        # rendered by run-qe-upgrade.sh into a per-release worktree from the
        # staged bundle digest — pre-GA the release repo has no such catalog.
        bundle_digest = str(qe.get("bundle_digest") or "").strip()
        if not bundle_digest:
            raise ValueError("no qe.bundle_digest in release-state.yaml")
        if not bundle_digest.startswith("sha256:"):
            bundle_digest = f"sha256:{bundle_digest}"
        release_repo = repo_dirs.get("cert-manager-operator-release")
        if not release_repo:
            raise ValueError(
                "config.json zstream.repo_dirs.cert-manager-operator-release "
                "is not set — needed to render the temp catalog"
            )
        cc = data.get("cve_compare") if isinstance(data.get("cve_compare"), dict) else {}
        stage_reg = str(cc.get("stage_registry") or "").strip() or "registry.stage.redhat.io"
        release_id = str(data.get("release") or f"cm-{run.version.lstrip('v')}").strip()
        from src.services.script_runner import automation_root

        worktree_dir = Path(automation_root()) / "releases" / release_id / "qe-catalog"
        args = [
            "--ocp-version", ocp,
            "--channel", channel,
            "--staged-index-image", index_image,
            "--kubeconfig", kubeconfig,
            "--bundle-image",
            f"{stage_reg}/cert-manager/cert-manager-operator-bundle@{bundle_digest}",
            "--release-repo", release_repo,
            "--worktree-dir", str(worktree_dir),
            "--new-version", run.version.lstrip("v"),
            "--no-cleanup",
        ]
        return args

    # e2e — platform from the cluster row; first defaults to AWS, last to GCP.
    platform = str(cluster.get("platform") or "").strip().lower() or (
        "aws" if sub.endswith("_first") else "gcp"
    )
    if platform not in ("aws", "gcp"):
        raise ValueError(f"unsupported platform '{platform}' for OCP {ocp} (aws|gcp)")
    args = ["--platform", platform, "--kubeconfig", kubeconfig]
    operator_repo = repo_dirs.get("cert-manager-operator")
    if operator_repo:
        args += ["--repo-dir", operator_repo]
    return args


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

    try:
        args = build_script_args(run, stage, extra_args)
    except ValueError as exc:
        # Bad/missing state inputs (e.g. no kubeconfig pasted into
        # qe.clusters): fail the stage with the actionable message instead of
        # leaving it stuck RUNNING inside a background task.
        stage.exit_code = 2
        stage.log_text = f"[ERROR] {exc}\n"
        stage.status = FAILED
        stage.completed_at = _now()
        run.updated_at = _now()
        await db.commit()
        await _publish_progress(run, stage)
        return stage

    result = await run_script(
        script_key=script_key_for(sdef, stage.sub_key),
        args=args,
        stage_key=stage.stage_key,
        sub_key=stage.sub_key,
        version=run.version,
    )

    # A user-requested stop fully resets the stage so it can be re-run from
    # the start: status, timestamps, exit code, log, and artifacts all cleared.
    from src.services.script_runner import pop_stop_requested

    if pop_stop_requested(run.version, stage.stage_key, stage.sub_key):
        stage.exit_code = None
        stage.log_text = ""
        stage.artifacts_json = None
        stage.status = NOT_STARTED
        stage.started_at = None
        stage.completed_at = None
        run.updated_at = _now()
        await db.commit()
        await _publish_progress(run, stage)
        return stage

    stage.exit_code = result["exit_code"]
    stage.log_text = result["log"]
    stage.status = COMPLETED if result["exit_code"] == 0 else FAILED
    stage.completed_at = _now()

    artifacts = dict(result["artifacts"])

    if artifacts:
        stage.artifacts_json = json.dumps(artifacts)

    if stage.status == COMPLETED:
        await _apply_post_stage_effects(db, run, stage, artifacts)

    run.updated_at = _now()
    await db.commit()
    await _publish_progress(run, stage)
    return stage


def _xy(version: str) -> str:
    """'1.18.6' / 'v1.18.6' -> '1.18'; '' if not X.Y.Z."""
    parts = (version or "").strip().lstrip("v").split(".")
    if len(parts) == 3 and all(p.isdigit() for p in parts):
        return f"{parts[0]}.{parts[1]}"
    return ""


def zstream_target(comp: dict) -> tuple[str, str]:
    """(latest, current) from one rebase-check component, z-stream safe.

    A z-stream never changes a component's X.Y. Only a `latest` on the same
    line as `current` is returned; anything else (e.g. 1.21.3 for a 1.18.6
    pin, or an unreadable current version) is dropped so it can never reach
    NEW_CERT_MANAGER_VERSION / NEW_ISTIO_CSR_VERSION.
    """
    latest = (comp.get("latest") or "").strip().lstrip("v")
    current = (comp.get("current") or "").strip().lstrip("v")
    if not _xy(current):
        current = ""
    if latest and (not current or _xy(latest) != _xy(current)):
        logger.warning(
            "Rebase check: ignoring %s target %s (current %s) — not on the "
            "same z-stream line",
            comp.get("name", "?"),
            latest,
            current or "?",
        )
        latest = ""
    return latest, current


def _keep_on_line(latest: str, existing: str, current: str) -> str:
    """New tracker value for a component target.

    Prefer the check's z-stream target. Otherwise keep the existing value,
    unless it is on a different X.Y line than the pinned version — that is a
    stale y-stream value from an older check and is cleared.
    """
    if latest:
        return latest
    if existing and current and _xy(existing) != _xy(current):
        logger.warning(
            "Rebase check: clearing stale target %s (pinned %s is on another line)",
            existing,
            current,
        )
        return ""
    return existing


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
    # A rebase PR was raised for real (not a dry run): the merged rebase will
    # change the CVE set, so flag the CVE analysis for a re-check.
    if stage.stage_key == "rebase_check" and stage.sub_key.startswith("pr_"):
        if artifacts.get("status") == "pushed" and artifacts.get("pr_url"):
            run.cve_recheck_pending = True
            logger.info("Rebase PR raised for %s: %s", run.version, artifacts["pr_url"])
        return

    # The rebase check discovers the component versions for this z-stream;
    # seed the tracker with them so they are entered exactly once.
    if stage.stage_key == "rebase_check":
        before = (run.upstream_version, run.istio_csr_version)
        for comp in artifacts.get("components") or []:
            if not isinstance(comp, dict):
                continue
            name = comp.get("name", "")
            latest, current = zstream_target(comp)
            if name == "jetstack":
                run.upstream_version = _keep_on_line(
                    latest, run.upstream_version, current
                )
                run.previous_upstream_version = (
                    current or run.previous_upstream_version
                )
            elif name == "istio-csr":
                run.istio_csr_version = _keep_on_line(
                    latest, run.istio_csr_version, current
                )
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

    # The analysis script returns the triage output: the chai-bot prompt to
    # paste into Slack, the bucketed CVEs, and the per-bucket PR-raising prompts.
    if stage.stage_key == "cve_selection":
        prompt = artifacts.get("chaibot_prompt") or artifacts.get("prompt")
        if isinstance(prompt, str) and prompt.strip():
            run.chaibot_prompt = prompt
            logger.info("Stored chai-bot prompt for %s", run.version)
        buckets = artifacts.get("buckets")
        if isinstance(buckets, dict):
            run.cve_buckets_json = json.dumps(buckets)
            logger.info("Stored %d CVE buckets for %s", len(buckets), run.version)
            await _write_back_cve_buckets(db, run, buckets)
        return

    return


# When a CVE's per-component buckets disagree (zstream-cve-triage now buckets
# per (CVE, component) since one CVE can have a separate Jira ticket per
# affected component), BranchCVE is still a single row per (branch, CVE) —
# pick the bucket to surface by this actionable-first priority.
_BUCKET_WRITEBACK_PRIORITY = (
    "version-bump",
    "trivial-backport",
    "non-trivial-backport",
    "needs-secondary-review",
    "no-chai-bot-analysis",
    "needs-review",  # legacy
    "not-affected",
)


async def _write_back_cve_buckets(
    db: AsyncSession, run: ZStreamRun, buckets: dict[str, list]
) -> None:
    """Push the zstream-cve-triage buckets onto the CVE Matrix's BranchCVE.fix_type.

    The triage skill's buckets mirror the dashboard's own FixType taxonomy
    (see automation/skills/zstream-cve-triage/SKILL.md) for the 5 that have a
    FixType equivalent, so a CVE that was actually triaged here should show
    that triage result in the CVE Matrix instead of (or in addition to) the
    deterministic fix_classifier guess. The 3 buckets with no FixType
    equivalent (sustaining-tag-needed, go-stdlib-rebuild, not-reachable) are
    simply not in BUCKET_TO_FIX_TYPE, so they leave fix_type untouched.
    Only CVEs this run's bucket output actually covers are touched; every
    other BranchCVE row for the branch is left as the heuristic classifier
    left it. Matches on run.branch_name, the same branch the matrix filters
    on (see src/api/v1/matrix.py).
    """
    if not run.branch_name:
        return

    # Bucket values are pair ids: "<cve>" (no Jira ticket found) or
    # "<cve>:<component>". Group by bare cve_id -> {component: bucket} so a
    # BranchCVE row can be matched on its own component first.
    by_cve: dict[str, dict[str, str]] = {}
    for bucket, pair_ids in buckets.items():
        if not isinstance(pair_ids, list):
            continue
        for pair_id in pair_ids:
            if not isinstance(pair_id, str):
                continue
            cve_id, _, component = pair_id.partition(":")
            by_cve.setdefault(cve_id, {})[component] = bucket
    if not by_cve:
        return

    branch_result = await db.execute(
        select(ReleaseBranch).where(ReleaseBranch.name == run.branch_name)
    )
    branch = branch_result.scalar_one_or_none()
    if branch is None:
        return

    cves_result = await db.execute(
        select(CVEEntry).where(CVEEntry.cve_id.in_(by_cve.keys()))
    )
    cve_by_db_id = {cve.id: cve.cve_id for cve in cves_result.scalars().all()}
    if not cve_by_db_id:
        return

    bcves_result = await db.execute(
        select(BranchCVE).where(
            BranchCVE.branch_id == branch.id,
            BranchCVE.cve_id.in_(cve_by_db_id.keys()),
        )
    )
    updated = 0
    for bcve in bcves_result.scalars().all():
        cve_id = cve_by_db_id.get(bcve.cve_id)
        per_component = by_cve.get(cve_id or "") or {}
        if not per_component:
            continue
        bucket = per_component.get(bcve.component) or per_component.get("")
        if bucket is None:
            for candidate in _BUCKET_WRITEBACK_PRIORITY:
                if candidate in per_component.values():
                    bucket = candidate
                    break
        fix_type = BUCKET_TO_FIX_TYPE.get(bucket or "")
        if fix_type is not None and bcve.fix_type != fix_type:
            bcve.fix_type = fix_type
            updated += 1
    if updated:
        logger.info(
            "Wrote back %d triaged fix_type(s) to the CVE Matrix for %s",
            updated, run.branch_name,
        )


async def reset_run(db: AsyncSession, run: ZStreamRun, keep_versions: bool = True) -> None:
    """Restart a run: every stage back to not started, logs/results cleared.

    The tracker (version, branch, channel, Jira key, notes) is kept. With
    keep_versions=False the rebase-check results, CVE selection, chai-bot
    prompt and release-state.yaml text are cleared too. Nothing outside the
    dashboard is touched (PRs, branches, Jira, files on disk stay as they are).
    """
    from sqlalchemy import delete as sa_delete

    await db.execute(sa_delete(ZStreamStage).where(ZStreamStage.run_id == run.id))
    for row in stage_rows_for_new_run(run.id):
        db.add(row)

    run.status = IN_PROGRESS
    run.cve_recheck_pending = False
    if not keep_versions:
        run.upstream_version = ""
        run.previous_upstream_version = ""
        run.istio_csr_version = ""
        run.previous_istio_csr_version = ""
        run.selected_cve_ids_json = "[]"
        run.cve_jql = ""
        run.chaibot_prompt = ""
        run.release_yaml_text = ""
    run.updated_at = _now()
    await db.commit()
    logger.info("Reset z-stream run %s (keep_versions=%s)", run.version, keep_versions)


async def delete_run(db: AsyncSession, run: ZStreamRun) -> None:
    """Delete a run and its stages (dashboard data only)."""
    from sqlalchemy import delete as sa_delete

    await db.execute(sa_delete(ZStreamStage).where(ZStreamStage.run_id == run.id))
    await db.delete(run)
    await db.commit()
    logger.info("Deleted z-stream run %s", run.version)


async def clear_cve_recheck(db: AsyncSession, run: ZStreamRun) -> None:
    """Acknowledge the post-rebase CVE re-check."""
    run.cve_recheck_pending = False
    run.updated_at = _now()
    await db.commit()
