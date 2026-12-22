from __future__ import annotations

import asyncio
import json
import logging

from fastapi import APIRouter, BackgroundTasks, HTTPException
from sqlalchemy import select

from src.core.config import get_settings
from src.core.dependencies import DBSession
from src.db.engine import get_session_factory
from src.models.zstream import ZStreamRun, ZStreamStage
from src.schemas.zstream import (
    CreateRunRequest,
    CveSelectionUpdate,
    JqlCveHit,
    JqlSearchOut,
    JqlSearchRequest,
    ManualStageUpdate,
    QeInputs,
    QeResultOut,
    ReleaseYamlOut,
    ReleaseYamlUpdate,
    ResolveCatalogOut,
    ResolveDigestOut,
    ResolveStageImagesOut,
    ResolveStageImagesRequest,
    RunStageRequest,
    StageLogOut,
    ZStreamAvailableVersionsOut,
    ZStreamRunOut,
    ZStreamRunSummary,
    ZStreamScriptInfo,
    ZStreamStageOut,
    ZStreamPrefillOut,
)
from src.services import zstream_pipeline as pipeline
from src.services.script_runner import script_available
from src.services.version_discovery import discover_available_versions, prefill_for_version

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/zstream", tags=["zstream"])

_VALID_MANUAL_STATUSES = {
    pipeline.NOT_STARTED,
    pipeline.COMPLETED,
    pipeline.FAILED,
    pipeline.SKIPPED,
}


def _loads(raw: str, fallback):
    try:
        return json.loads(raw) if raw else fallback
    except json.JSONDecodeError:
        return fallback


def _stage_out(stage: ZStreamStage, all_stages: list[ZStreamStage]) -> ZStreamStageOut:
    sdef = pipeline.STAGE_BY_KEY.get(stage.stage_key)
    title = pipeline.stage_title(sdef, stage.sub_key) if sdef else stage.stage_key
    script_key = pipeline.script_key_for(sdef, stage.sub_key) if sdef else ""
    return ZStreamStageOut(
        id=stage.id,
        stage_key=stage.stage_key,
        sub_key=stage.sub_key,
        order=stage.order,
        title=title,
        kind=sdef.kind if sdef else "script",
        status=stage.status,
        started_at=stage.started_at,
        completed_at=stage.completed_at,
        exit_code=stage.exit_code,
        artifacts=_loads(stage.artifacts_json, {}),
        notes=stage.notes,
        script_available=script_available(script_key) if script_key else False,
        unlocked=pipeline.is_unlocked(stage, all_stages),
        optional=bool(sdef and sdef.optional),
    )


def _run_out(run: ZStreamRun, stages: list[ZStreamStage]) -> ZStreamRunOut:
    return ZStreamRunOut(
        id=run.id,
        version=run.version,
        branch_name=run.branch_name,
        previous_version=run.previous_version,
        channel=run.channel,
        csv_name=run.csv_name,
        replaces_csv=run.replaces_csv,
        upstream_version=run.upstream_version,
        istio_csr_version=run.istio_csr_version or "",
        previous_upstream_version=run.previous_upstream_version or "",
        previous_istio_csr_version=run.previous_istio_csr_version or "",
        ocp_versions=_loads(run.ocp_versions_json, []),
        target_date=run.target_date,
        jira_key=run.jira_key,
        status=run.status,
        cve_recheck_pending=bool(run.cve_recheck_pending),
        selected_cve_ids=_loads(run.selected_cve_ids_json, []),
        cve_jql=run.cve_jql or "",
        chaibot_prompt=run.chaibot_prompt or "",
        cve_buckets=_loads(run.cve_buckets_json, {}),
        notes=run.notes,
        created_at=run.created_at,
        updated_at=run.updated_at,
        stages=[_stage_out(s, stages) for s in stages],
    )


async def _require_run(db: DBSession, version: str) -> ZStreamRun:
    run = await pipeline.get_run(db, version)
    if run is None:
        raise HTTPException(status_code=404, detail=f"No z-stream run for version '{version}'")
    return run


@router.get("/scripts", response_model=list[ZStreamScriptInfo])
async def list_scripts():
    """Report which automation scripts are wired up vs. still stubbed."""
    cfg = get_settings().zstream
    out: list[ZStreamScriptInfo] = []
    for sdef in pipeline.STAGES:
        if sdef.sub_stages or sdef.actions:
            if sdef.script_key:
                out.append(ZStreamScriptInfo(
                    key=sdef.script_key,
                    title=sdef.title,
                    path=cfg.scripts.get(sdef.script_key, ""),
                    available=script_available(sdef.script_key),
                ))
            for sub_key, title, script_key in (*sdef.sub_stages, *sdef.actions):
                if not script_key:
                    continue
                out.append(ZStreamScriptInfo(
                    key=script_key,
                    title=f"{sdef.title} — {title}",
                    path=cfg.scripts.get(script_key, ""),
                    available=script_available(script_key),
                ))
        elif sdef.script_key:
            out.append(ZStreamScriptInfo(
                key=sdef.script_key,
                title=sdef.title,
                path=cfg.scripts.get(sdef.script_key, ""),
                available=script_available(sdef.script_key),
            ))
    return out


@router.get("/preflight")
async def preflight():
    """Report whether the host tools the ART scripts need are installed."""
    import shutil

    from src.services.script_runner import automation_root

    tools = [
        ("yq", "mikefarah yq v4 — required by every ART script"),
        ("jq", "JSON processing"),
        ("git", "repo access"),
        ("gh", "opens the version bump PR (optional)"),
        ("skopeo", "tag collision check + staged bundle digest"),
        ("trivy", "QE CVE compare (needs >= 0.75)"),
        ("podman", "QE image inspection"),
        ("go", "QE CVE compare (Go stdlib backport check)"),
        ("oc", "QE: extract the FBC catalog + upgrade-path tests"),
    ]
    checks = [
        {"name": n, "purpose": p, "available": shutil.which(n) is not None}
        for n, p in tools
    ]

    root = automation_root()
    return {
        "automation_root": str(root),
        "automation_root_exists": root.exists(),
        "safe_mode": get_settings().zstream.safe_mode,
        "rebase_pr_components": get_settings().zstream.rebase_pr_components,
        "tools": checks,
        "missing_required": [
            c["name"] for c in checks if not c["available"] and c["name"] in ("yq", "jq", "git")
        ],
    }


@router.get("/defaults")
async def get_defaults(version: str = "", branch: str = ""):
    """Derive channel / CSV / replaces metadata for the Stage 0 form."""
    cfg = get_settings().zstream
    derived = pipeline.derive_defaults(version, branch) if version else {}
    return {
        **derived,
        "ocp_versions": [],
        "jira_project_key": cfg.jira_tracker.project_key,
        "jira_issue_type": cfg.jira_tracker.issue_type,
    }


@router.get("/prefill", response_model=ZStreamPrefillOut)
async def prefill_fields(version: str):
    """Every Stage-0 field for a version, fetched from the real repos.

    Operand pins and the CSV upgrade edge come from the operator repo's
    cert-manager-X.Y branch; OCP target versions and the Go toolchain from
    ocp-build-data's group.yml on the same-named branch — the same values
    check-ocp-build-data.sh compares the generated state file against, so
    what the form shows is what ART has.
    """
    if not version.strip():
        raise HTTPException(status_code=400, detail="version is required")
    data = await prefill_for_version(version.strip())
    return ZStreamPrefillOut(version=version.strip(), **data)


@router.get("/available-versions", response_model=ZStreamAvailableVersionsOut)
async def get_available_versions(refresh: bool = False):
    """Every available CM version, discovered from the downstream operator repo.

    The operator repo (openshift/cert-manager-operator) has one
    cert-manager-X.Y branch per supported CM line; each branch's Makefile
    pins the operator bundle version (the z-stream version to automate)
    plus the cert-manager / istio-csr operand versions. Cached in memory
    for 10 minutes; ?refresh=true forces a re-fetch.
    """
    return await discover_available_versions(force=refresh)


@router.get("/runs", response_model=list[ZStreamRunSummary])
async def list_runs(db: DBSession):
    result = await db.execute(select(ZStreamRun).order_by(ZStreamRun.created_at.desc()))
    return list(result.scalars().all())


@router.get("/runs/{version}", response_model=ZStreamRunOut)
async def get_run_detail(db: DBSession, version: str):
    run = await _require_run(db, version)
    stages = await pipeline.get_stages(db, run.id)
    return _run_out(run, stages)


@router.post("/runs", response_model=ZStreamRunOut, status_code=201)
async def create_run(db: DBSession, req: CreateRunRequest):
    """Stage 0: create the release tracker and the pipeline run.

    Jira ticket creation is best-effort — if it fails, the run is still
    created so the pipeline works without Jira write access.
    """
    version = req.version.strip()
    if not version:
        raise HTTPException(status_code=400, detail="version is required")

    cfg = get_settings().zstream
    # Layered fill: what the request carries, then live repo data, then the
    # naming-convention derivations — so a version-only POST creates a fully
    # populated run.
    derived = pipeline.derive_defaults(version, req.branch_name)
    prefill: dict = {}
    try:
        prefill = await prefill_for_version(version)
    except Exception as exc:  # noqa: BLE001 - prefill is best-effort
        logger.warning("Prefill for %s failed: %s", version, exc)

    # A group with no ocp-build-data cannot be automated — the ART scripts
    # compare against group.yml. Refuse unless OCP versions are given by
    # hand (the form flags this before submit; this guards API callers).
    if prefill.get("obd_missing") and not req.ocp_versions:
        minor = version.strip().lstrip("v").rsplit(".", 1)[0]
        raise HTTPException(
            status_code=409,
            detail=(
                f"cert-manager-{minor} needs to be onboarded with ART — no "
                f"ocp-build-data group.yml / OCP_TARGET_VERSIONS for it. "
                f"Provide target OCP versions to create the run anyway."
            ),
        )

    def _pick(field: str, req_value: str | list | None):
        if field == "ocp_versions":
            return req_value or prefill.get("ocp_versions") or []
        if req_value:
            return req_value
        return prefill.get(field, "") or derived.get(field, "")

    data = {
        "version": version,
        "branch_name": _pick("branch_name", req.branch_name),
        "previous_version": _pick("previous_version", req.previous_version),
        "channel": _pick("channel", req.channel),
        "csv_name": _pick("csv_name", req.csv_name),
        "replaces_csv": _pick("replaces_csv", req.replaces_csv),
        "upstream_version": _pick("upstream_version", req.upstream_version),
        "istio_csr_version": _pick("istio_csr_version", req.istio_csr_version),
        "ocp_versions": _pick("ocp_versions", req.ocp_versions),
        "target_date": req.target_date,
        "notes": req.notes,
        "jira_key": req.existing_jira_key.strip(),
    }
    prefill_warnings = [w for w in prefill.get("warnings", []) if w]

    jira_warning = ""
    if req.create_jira_ticket and cfg.safe_mode:
        # Safe mode never writes to Jira; the run is created without a ticket.
        jira_warning = "safe_mode is on — no Jira ticket was created"
        logger.info("Safe mode: skipped Jira tracker creation for %s", version)
    elif req.create_jira_ticket and not data["jira_key"]:
        from src.services.jira_issue import create_issue

        tracker = cfg.jira_tracker
        fmt = {
            "version": version,
            "branch": data["branch_name"],
            "channel": data["channel"],
        }
        try:
            created = await create_issue(
                project_key=tracker.project_key,
                issue_type=tracker.issue_type,
                summary=tracker.summary_template.format(**fmt),
                description=tracker.description_template.format(**fmt),
                labels=["z-stream", "automation"],
            )
            data["jira_key"] = created["key"]
        except Exception as exc:  # noqa: BLE001 - never block run creation on Jira
            jira_warning = str(exc)
            logger.warning("Jira tracker creation failed for %s: %s", version, exc)

    try:
        run = await pipeline.create_run(db, data)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    if prefill_warnings and not data["ocp_versions"]:
        prefill_warnings.append("no OCP target versions could be fetched — fill them in the run")
    if prefill_warnings:
        run.notes = (
            (run.notes + "\n" if run.notes else "")
            + "[Auto-fetch: " + "; ".join(prefill_warnings) + "]"
        ).strip()

    if jira_warning:
        run.notes = (run.notes + f"\n[Jira tracker not created: {jira_warning}]").strip()
        await db.commit()

    stages = await pipeline.get_stages(db, run.id)
    return _run_out(run, stages)


async def _find_stage(
    db: DBSession, run: ZStreamRun, stage_key: str, sub_key: str
) -> tuple[ZStreamStage, list[ZStreamStage]]:
    stages = await pipeline.get_stages(db, run.id)
    match = next(
        (s for s in stages if s.stage_key == stage_key and s.sub_key == (sub_key or "")),
        None,
    )
    if match is None:
        raise HTTPException(
            status_code=404,
            detail=f"Stage '{stage_key}{'/' + sub_key if sub_key else ''}' not found",
        )
    return match, stages


@router.post("/runs/{version}/stages/{stage_key}/run")
async def run_stage(
    db: DBSession,
    version: str,
    stage_key: str,
    req: RunStageRequest,
    background_tasks: BackgroundTasks,
):
    """Trigger a script-backed stage in the background."""
    run = await _require_run(db, version)
    sdef = pipeline.STAGE_BY_KEY.get(stage_key)
    if sdef is None:
        raise HTTPException(status_code=404, detail=f"Unknown stage '{stage_key}'")
    if not (sdef.kind in ("script", "group") or sdef.script_key):
        raise HTTPException(
            status_code=400,
            detail=f"Stage '{stage_key}' is {sdef.kind}, not script-backed",
        )

    stage, stages = await _find_stage(db, run, stage_key, req.sub_key)
    if stage.status == pipeline.RUNNING:
        raise HTTPException(status_code=409, detail="Stage is already running")
    if not req.force and not pipeline.is_unlocked(stage, stages):
        raise HTTPException(
            status_code=409,
            detail="Earlier stages are incomplete. Use force to run anyway.",
        )

    run_id, stage_id = run.id, stage.id
    extra_args = list(req.extra_args)

    async def _do_run():
        factory = get_session_factory()
        async with factory() as session:
            r = await session.get(ZStreamRun, run_id)
            s = await session.get(ZStreamStage, stage_id)
            if r is None or s is None:
                return
            await pipeline.execute_stage(session, r, s, extra_args)

    background_tasks.add_task(_do_run)
    return {
        "status": "started",
        "version": version,
        "stage_key": stage_key,
        "sub_key": req.sub_key,
    }


@router.post("/runs/{version}/stages/{stage_key}/stop")
async def stop_stage(
    db: DBSession,
    version: str,
    stage_key: str,
    req: RunStageRequest,
):
    """Stop a running script stage and reset it so it can be re-run.

    Kills the script's whole process group (bash -> make -> go test). The
    pipeline resets the stage to not_started once the process exits.
    """
    from src.services.script_runner import stop_script

    run = await _require_run(db, version)
    stage, _stages = await _find_stage(db, run, stage_key, req.sub_key)
    if stage.status != pipeline.RUNNING:
        raise HTTPException(status_code=409, detail="Stage is not running")

    from src.services.script_runner import is_running

    stopped = await stop_script(run.version, stage_key, req.sub_key)
    if stopped:
        return {"status": "stopping", "version": version, "stage_key": stage_key, "sub_key": req.sub_key}

    if is_running(run.version, stage_key, req.sub_key):
        # Registered between the two checks — a stop raced a completion.
        raise HTTPException(
            status_code=409, detail="Stage is no longer running (it may have just finished)"
        )

    # Not in the registry: either it just finished normally (the background
    # task completes it momentarily) or the run was orphaned by a backend
    # restart. Give a normal finish a short window, then reset the stuck row.
    await asyncio.sleep(3)
    await db.refresh(stage)
    if stage.status != pipeline.RUNNING:
        raise HTTPException(
            status_code=409, detail="Stage is no longer running (it may have just finished)"
        )
    stage.status = pipeline.NOT_STARTED
    stage.started_at = None
    stage.completed_at = None
    stage.exit_code = None
    stage.log_text = ""
    # artifacts_json is NOT NULL — reset to an empty JSON object, never None
    stage.artifacts_json = "{}"
    run.updated_at = pipeline._now()
    await db.commit()
    await pipeline._publish_progress(run, stage)
    return {
        "status": "reset",
        "detail": "No live process found (orphaned run); stage reset with logs cleared",
        "version": version,
        "stage_key": stage_key,
        "sub_key": req.sub_key,
    }


@router.patch("/runs/{version}/stages/{stage_key}", response_model=ZStreamStageOut)
async def update_stage(
    db: DBSession,
    version: str,
    stage_key: str,
    req: ManualStageUpdate,
    sub_key: str = "",
):
    """Manually set status / notes / artifacts (used by the ART stages)."""
    run = await _require_run(db, version)
    stage, stages = await _find_stage(db, run, stage_key, sub_key)

    if req.status is not None:
        if req.status not in _VALID_MANUAL_STATUSES:
            raise HTTPException(status_code=400, detail=f"Invalid status '{req.status}'")
        stage.status = req.status
        if req.status == pipeline.COMPLETED and stage.started_at is None:
            stage.started_at = pipeline._now()
        stage.completed_at = (
            pipeline._now() if req.status in pipeline.TERMINAL_OK else None
        )
        # Completing the final Production Release stage ships the run;
        # moving it off completed puts the run back in progress.
        if stage.stage_key == "prod":
            run.status = (
                pipeline.PRODUCTION_COMPLETE
                if stage.status == pipeline.COMPLETED
                else pipeline.IN_PROGRESS
            )
    if req.notes is not None:
        stage.notes = req.notes
    if req.artifacts is not None:
        stage.artifacts_json = json.dumps(req.artifacts)

    run.updated_at = pipeline._now()
    await db.commit()
    await db.refresh(stage)
    return _stage_out(stage, stages)


@router.get("/runs/{version}/stages/{stage_key}/log", response_model=StageLogOut)
async def get_stage_log(db: DBSession, version: str, stage_key: str, sub_key: str = ""):
    run = await _require_run(db, version)
    stage, _ = await _find_stage(db, run, stage_key, sub_key)
    return StageLogOut(
        stage_key=stage.stage_key,
        sub_key=stage.sub_key,
        status=stage.status,
        exit_code=stage.exit_code,
        log=stage.log_text,
    )


@router.put("/runs/{version}/selected-cves", response_model=ZStreamRunOut)
async def put_selected_cves(db: DBSession, version: str, req: CveSelectionUpdate):
    """Persist the CVEs chosen from the Release Planner for this release."""
    run = await _require_run(db, version)
    await pipeline.set_selected_cves(
        db, run, req.cve_ids, req.mark_completed, req.jql
    )
    stages = await pipeline.get_stages(db, run.id)
    return _run_out(run, stages)


@router.post("/cve-search", response_model=JqlSearchOut)
async def cve_search(req: JqlSearchRequest):
    """Find CVEs via a raw Jira JQL query, for the CVE selection step."""
    from src.services.jira_discovery import (
        _VULN_FIELDS,
        _get_jira_credentials,
        _query_jira_rest,
        parse_vulnerability_ticket,
    )

    jira_url, api_token, email = _get_jira_credentials()
    if not (jira_url and api_token and email):
        raise HTTPException(
            status_code=400, detail="Jira credentials are not configured in config.json"
        )

    try:
        issues = await _query_jira_rest(
            req.jql, jira_url, api_token, email,
            max_results=req.max_results, fields=_VULN_FIELDS,
        )
    except Exception as exc:  # noqa: BLE001 - surface Jira/network errors to the UI
        raise HTTPException(status_code=502, detail=f"Jira query failed: {exc}")

    hits: list[JqlCveHit] = []
    seen: set[str] = set()
    for issue in issues:
        ticket = parse_vulnerability_ticket(issue)
        if ticket is None or ticket.cve_id in seen:
            continue
        seen.add(ticket.cve_id)
        hits.append(JqlCveHit(
            cve_id=ticket.cve_id,
            jira_key=ticket.jira_key,
            summary=ticket.summary,
            status=ticket.status,
            severity=ticket.severity,
            cvss_score=ticket.cvss_score,
            due_date=ticket.due_date,
            affected_image=ticket.affected_image,
        ))

    return JqlSearchOut(jql=req.jql, count=len(hits), results=hits)


@router.post("/runs/{version}/reset", response_model=ZStreamRunOut)
async def reset_run(db: DBSession, version: str, keep_versions: bool = True):
    """Restart the automation for a version: all stages back to not started.

    Keeps the tracker fields. `keep_versions=false` also clears rebase-check
    versions, CVE selection and the stored release-state.yaml text. Does not
    touch PRs, branches, Jira or files already written.
    """
    run = await _require_run(db, version)
    stages = await pipeline.get_stages(db, run.id)
    if any(s.status == pipeline.RUNNING for s in stages):
        raise HTTPException(status_code=409, detail="A stage is still running; wait for it to finish")
    await pipeline.reset_run(db, run, keep_versions=keep_versions)
    stages = await pipeline.get_stages(db, run.id)
    return _run_out(run, stages)


@router.delete("/runs/{version}", status_code=204)
async def delete_run(db: DBSession, version: str):
    """Delete the automation for a version so it can be started from scratch.

    Only incomplete automations can be deleted: a run whose Production Release
    stage completed is a shipped-release record and is kept.
    """
    run = await _require_run(db, version)
    stages = await pipeline.get_stages(db, run.id)
    if any(s.status == pipeline.RUNNING for s in stages):
        raise HTTPException(status_code=409, detail="A stage is still running; wait for it to finish")
    if pipeline.is_production_complete(run, stages):
        raise HTTPException(
            status_code=409,
            detail=(
                f"v{version} is production complete — shipped releases are kept "
                "and cannot be deleted"
            ),
        )
    await pipeline.delete_run(db, run)


@router.post("/runs/{version}/ack-cve-recheck", response_model=ZStreamRunOut)
async def ack_cve_recheck(db: DBSession, version: str):
    """Dismiss the post-rebase CVE re-check reminder."""
    run = await _require_run(db, version)
    await pipeline.clear_cve_recheck(db, run)
    stages = await pipeline.get_stages(db, run.id)
    return _run_out(run, stages)


@router.get("/runs/{version}/release-yaml", response_model=ReleaseYamlOut)
async def get_release_yaml(db: DBSession, version: str):
    """Return the release-state.yaml — from disk if present, else the DB copy."""
    from src.services import release_state

    run = await _require_run(db, version)
    stage, _ = await _find_stage(db, run, "release_yaml", "")

    on_disk = release_state.read_state(run.version)
    content = on_disk or run.release_yaml_text
    return ReleaseYamlOut(
        version=run.version,
        content=content,
        status=stage.status,
        path=str(release_state.state_path(run.version)),
        exists_on_disk=bool(on_disk),
    )


@router.post("/runs/{version}/release-yaml/generate", response_model=ReleaseYamlOut)
async def generate_release_yaml(db: DBSession, version: str):
    """Render a schema v2 release-state.yaml from the run metadata.

    Empty run fields are first backfilled from the operator repo and
    ocp-build-data (operand pins, CSV upgrade edge, OCP target versions,
    Go toolchain), so everything knowable before the ART build arrives
    filled in. Fields the rebase check already set are never overwritten;
    OCP target versions are additionally ALWAYS refreshed from the live
    ocp-build-data group.yml, so a stale list from run creation never
    reaches the state file.
    """
    from src.services import release_state

    run = await _require_run(db, version)
    stage, _ = await _find_stage(db, run, "release_yaml", "")

    go_version = ""
    try:
        prefill = await prefill_for_version(run.version)
        for attr in ("branch_name", "channel", "csv_name", "replaces_csv",
                     "previous_version", "upstream_version", "istio_csr_version"):
            if not (getattr(run, attr, "") or "").strip() and prefill.get(attr):
                setattr(run, attr, prefill[attr])
        # OCP target versions are always refreshed from the live ocp-build-data
        # group.yml (the same source the release tracker shows and
        # check-ocp-build-data.sh compares against) — a stale list captured at
        # run creation must never survive into the state file. Only a non-empty
        # live result overwrites (prefill degrades to [] offline/on rate limit,
        # which must not wipe what the run already has).
        if prefill.get("ocp_versions") and _loads(run.ocp_versions_json, []) != prefill["ocp_versions"]:
            run.ocp_versions_json = json.dumps(prefill["ocp_versions"])
        go_version = prefill.get("go_version", "")
        await db.commit()
    except Exception as exc:  # noqa: BLE001 - backfill is best-effort
        logger.warning("Generate backfill for %s failed: %s", version, exc)

    content = release_state.render_state(run, go_version=go_version)
    return ReleaseYamlOut(
        version=run.version,
        content=content,
        status=stage.status,
        path=str(release_state.state_path(run.version)),
        exists_on_disk=release_state.state_exists(run.version),
    )


@router.put("/runs/{version}/release-yaml", response_model=ReleaseYamlOut)
async def put_release_yaml(db: DBSession, version: str, req: ReleaseYamlUpdate):
    """Write release-state.yaml to the automation workspace and the DB."""
    from src.services import release_state

    run = await _require_run(db, version)
    stage, _ = await _find_stage(db, run, "release_yaml", "")

    run.release_yaml_text = req.content
    run.updated_at = pipeline._now()
    try:
        path = release_state.write_state(run.version, req.content)
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"Could not write state file: {exc}")

    if req.mark_completed:
        stage.status = pipeline.COMPLETED
        stage.started_at = stage.started_at or pipeline._now()
        stage.completed_at = pipeline._now()
    await db.commit()

    return ReleaseYamlOut(
        version=run.version,
        content=req.content,
        status=stage.status,
        path=str(path),
        exists_on_disk=True,
    )


# ─── QE Validation form ──────────────────────────────────────────
@router.get("/runs/{version}/qe-inputs", response_model=QeInputs)
async def get_qe_inputs(db: DBSession, version: str):
    """Prefill the QE form from the run's release-state.yaml."""
    run = await _require_run(db, version)
    from src.services import qe_inputs as qe

    return QeInputs(**qe.derive_qe_inputs(run.version))


@router.put("/runs/{version}/qe-inputs", response_model=QeInputs)
async def save_qe_inputs(db: DBSession, version: str, req: QeInputs):
    """Persist the QE form values back into release-state.yaml."""
    run = await _require_run(db, version)
    from src.services import qe_inputs as qe

    try:
        qe.save_qe_inputs(run.version, req.model_dump())
    except FileNotFoundError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception as exc:  # noqa: BLE001 - surface YAML write errors to the UI
        raise HTTPException(status_code=500, detail=f"Could not save QE inputs: {exc}")
    return QeInputs(**qe.derive_qe_inputs(run.version))


@router.get("/runs/{version}/qe-result", response_model=QeResultOut)
async def get_qe_result(db: DBSession, version: str, component: str = ""):
    """Return a component's CVE-compare log, the merged list, or the verify report."""
    run = await _require_run(db, version)
    from src.services import qe_inputs as qe

    return QeResultOut(**qe.read_qe_result(run.version, component))


@router.post("/runs/{version}/qe-inputs/resolve-digest", response_model=ResolveDigestOut)
async def resolve_qe_digest(db: DBSession, version: str):
    """Resolve the staged bundle digest via skopeo (needs skopeo login)."""
    run = await _require_run(db, version)
    from src.services import qe_inputs as qe

    try:
        digest = qe.resolve_bundle_digest(run.version)
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    return ResolveDigestOut(bundle_digest=digest)


@router.post(
    "/runs/{version}/qe-inputs/resolve-catalog", response_model=ResolveCatalogOut
)
async def resolve_qe_catalog(db: DBSession, version: str):
    """Fill the compare "from" (previous prod) images from the FBC catalog.

    Reads the previous version + its component digests from the
    cert-manager-operator-release checkout (no registry auth needed).
    """
    run = await _require_run(db, version)
    from src.services import qe_inputs as qe

    try:
        result = qe.resolve_from_catalog(run.version)
    except (RuntimeError, FileNotFoundError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return ResolveCatalogOut(**result)


@router.post(
    "/runs/{version}/qe-inputs/resolve-stage-images", response_model=ResolveStageImagesOut
)
async def resolve_qe_stage_images(db: DBSession, version: str, req: ResolveStageImagesRequest):
    """Fill the compare to/from pairs + staged bundle digest from the ART FBC.

    Extracts catalog.yaml from the first pasted FBC index (or the saved
    qe.clusters staged index images), reads the new version's bundle entry
    (staged "to" images) and the previous version's entry (prod "from"
    images). Needs `oc` on PATH and quay auth on the backend host.
    """
    run = await _require_run(db, version)
    from src.services import qe_inputs as qe

    index_images = [i.model_dump() for i in req.index_images] if req.index_images else None
    try:
        result = qe.resolve_stage_images(run.version, index_images)
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    return ResolveStageImagesOut(**result)
