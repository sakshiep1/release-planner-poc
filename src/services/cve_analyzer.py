"""Orchestrator: Jira-primary CVE discovery.

The Analyze button is Jira-only: CVEs (severity, CVSS, affected image,
status) come from open Jira Vulnerability tickets. There is no Cursor SDK
/ analyze-cve enrichment and no repo checkout. Fix types are deliberately
left empty (unclassified) — they are filled in later.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.sse import sse_broker
from src.models.branch import ReleaseBranch
from src.models.cve import CVEEntry
from src.models.fix import BranchCVE
from src.models.scan import ScanRun
from src.services.config_loader import get_releases_config

logger = logging.getLogger(__name__)


# ─── govulncheck helpers (standalone utilities) ─────────────────

def _resolve_govulncheck_path() -> str:
    """Find govulncheck binary, checking common install locations."""
    import shutil
    path = shutil.which("govulncheck")
    if path:
        return path
    home = os.path.expanduser("~")
    for candidate in [
        os.path.join(home, "go", "bin", "govulncheck"),
        "/usr/local/go/bin/govulncheck",
    ]:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return "govulncheck"


def _parse_govulncheck_json(raw: str) -> list[dict]:
    """Parse govulncheck's concatenated multi-line JSON output.

    govulncheck -json emits a stream of pretty-printed JSON objects
    (not newline-delimited), so we use raw_decode to parse each
    top-level value sequentially.
    """
    decoder = json.JSONDecoder()
    objects: list[dict] = []
    idx = 0
    length = len(raw)
    while idx < length:
        # Skip whitespace between top-level objects
        while idx < length and raw[idx] in " \t\r\n":
            idx += 1
        if idx >= length:
            break
        try:
            obj, end_idx = decoder.raw_decode(raw, idx)
            if isinstance(obj, dict):
                objects.append(obj)
            idx = end_idx
        except json.JSONDecodeError:
            idx += 1
    return objects


async def _run_govulncheck_for_cves(repo_path: str, timeout_s: int = 300) -> list[str]:
    """Run govulncheck and return a list of CVE IDs found."""
    govulncheck_bin = _resolve_govulncheck_path()
    try:
        proc = await asyncio.create_subprocess_exec(
            govulncheck_bin, "-json", "./...",
            cwd=repo_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except asyncio.TimeoutError:
        logger.error("govulncheck timed out after %ds", timeout_s)
        return []
    except FileNotFoundError:
        logger.error("govulncheck not found at '%s'. Install: go install golang.org/x/vuln/cmd/govulncheck@latest", govulncheck_bin)
        return []

    raw = stdout.decode(errors="replace")
    cve_ids: set[str] = set()

    for msg in _parse_govulncheck_json(raw):
        osv = msg.get("osv")
        if osv:
            aliases = osv.get("aliases", [])
            for a in aliases:
                if a.startswith("CVE-"):
                    cve_ids.add(a)
            if not any(a.startswith("CVE-") for a in aliases):
                osv_id = osv.get("id", "")
                if osv_id:
                    cve_ids.add(osv_id)

    return sorted(cve_ids)


# ─── Jira discovery ────────────────────────────────────────────

async def discover_from_jira(
    db: AsyncSession,
    branch: ReleaseBranch,
) -> ScanRun:
    """Jira-primary CVE discovery: fast scan from Vulnerability tickets.

    Creates CVEEntry + BranchCVE rows with Jira-provided severity, CVSS, and module.
    Maps Jira ticket status to verdict.
    """
    from src.services.jira_discovery import (
        discover_vulnerability_tickets_for_branch,
        _jira_status_to_verdict,
    )

    scan = ScanRun(
        branch_id=branch.id, scan_type="jira",
        status="running",
    )
    db.add(scan)
    await db.flush()

    await sse_broker.publish("scan_progress", {
        "branch": branch.name, "status": "jira_discovery",
    })

    try:
        tickets = await discover_vulnerability_tickets_for_branch(branch.name)
    except Exception:
        logger.exception("Jira Vulnerability discovery failed for %s", branch.name)
        scan.status = "failed"
        scan.error_log = "Jira Vulnerability query failed"
        scan.completed_at = datetime.now(timezone.utc)
        await db.commit()
        return scan

    imported = 0
    tickets_total = len(tickets)

    def _ticket_info(t) -> dict:
        return {
            "jira_key": t.jira_key,
            "summary": t.summary,
            "status": t.status,
            "affected_image": t.affected_image,
        }

    for ticket in tickets:
        cve_id = ticket.cve_id
        result = await db.execute(select(CVEEntry).where(CVEEntry.cve_id == cve_id))
        existing = result.scalar_one_or_none()

        if existing is None:
            cve_entry = CVEEntry(
                cve_id=cve_id,
                severity_rating=ticket.severity,
                cvss_score=ticket.cvss_score,
                affected_module=ticket.upstream_component,
                source="jira",
                jira_key=ticket.jira_key,
                linked_prs="[]",
            )
            db.add(cve_entry)
            await db.flush()
            cve_db_id = cve_entry.id
        else:
            if existing.severity_rating in (None, "UNKNOWN") and ticket.severity != "UNKNOWN":
                existing.severity_rating = ticket.severity
            if existing.cvss_score is None and ticket.cvss_score is not None:
                existing.cvss_score = ticket.cvss_score
            if not existing.affected_module and ticket.upstream_component:
                existing.affected_module = ticket.upstream_component
            if not existing.jira_key:
                existing.jira_key = ticket.jira_key
            if existing.source in ("govulncheck", "evidence"):
                existing.source = "both"
            cve_db_id = existing.id

        bcve_result = await db.execute(
            select(BranchCVE).where(
                BranchCVE.branch_id == branch.id,
                BranchCVE.cve_id == cve_db_id,
            )
        )
        existing_bcve = bcve_result.scalar_one_or_none()
        if existing_bcve is None:
            db.add(BranchCVE(
                branch_id=branch.id,
                cve_id=cve_db_id,
                risk_level=ticket.severity if ticket.severity != "UNKNOWN" else "UNKNOWN",
                confidence="HIGH",
                dependency_type="unknown",
                component="operator",
                affected_image=ticket.affected_image,
                linked_jira_tickets_json=json.dumps([_ticket_info(ticket)]),
            ))
            imported += 1
        else:
            if ticket.affected_image and not existing_bcve.affected_image:
                existing_bcve.affected_image = ticket.affected_image
            # Merge ticket into linked_jira_tickets_json (dedup by jira_key)
            try:
                existing_tickets = json.loads(existing_bcve.linked_jira_tickets_json or "[]")
            except (json.JSONDecodeError, TypeError):
                existing_tickets = []
            existing_keys = {t.get("jira_key") for t in existing_tickets}
            if ticket.jira_key not in existing_keys:
                existing_tickets.append(_ticket_info(ticket))
                existing_bcve.linked_jira_tickets_json = json.dumps(existing_tickets)

    bcve_count_result = await db.execute(
        select(BranchCVE).where(BranchCVE.branch_id == branch.id)
    )
    branch_cve_count = len(list(bcve_count_result.scalars().all()))
    unique_in_scan = len({t.cve_id for t in tickets})

    scan.status = "completed"
    scan.cves_found = branch_cve_count
    scan.completed_at = datetime.now(timezone.utc)
    await db.commit()

    await sse_broker.publish("scan_progress", {
        "branch": branch.name, "status": "completed", "cves_found": branch_cve_count,
    })
    logger.info(
        "Jira discovery for %s: %d tickets → %d unique CVE IDs → %d CVE rows on branch (%d new)",
        branch.name, tickets_total, unique_in_scan, branch_cve_count, imported,
    )
    return scan


# ─── Pipeline entry point ──────────────────────────────────────

async def analyze_all_branches(
    db: AsyncSession,
    skip_analysis: bool = False,
    branch_filter: list[str] | None = None,
    scan_type: str = "full",
) -> list[ScanRun]:
    """Run Jira Vulnerability discovery across active branches.

    Every scan mode ("full" / "analyze" / "jira") runs the same Jira-only
    pipeline: for each target branch, discover open Vulnerability tickets,
    link them to the branch, then classify + estimate. There is no
    analyze-cve / Cursor SDK enrichment — fix types stay empty until they
    are filled in later. `skip_analysis` is accepted for API/CLI
    compatibility and ignored.

    The "all_completed" SSE event is ALWAYS published before returning —
    on every exit path — because the dashboard's Analyze button only
    unlocks when it receives that event.

    Args:
        branch_filter: If provided, only scan these branch names. Branches
            are resolved from the database, so versions discovered on the
            operator repo (e.g. cert-manager-1.21, not yet in releases.yaml)
            can be analyzed too.
    """
    config = get_releases_config()

    from src.services.jira_discovery import _get_jira_credentials
    jira_url, jira_token, jira_email = _get_jira_credentials()
    jira_enabled = config.jira.enabled and bool(jira_url and jira_token and jira_email)
    if config.jira.enabled and not jira_enabled:
        logger.info("Jira enabled in config but credentials not set -- skipping Jira discovery")

    async def _finish(results: list[ScanRun]) -> list[ScanRun]:
        # Always tell the UI the pipeline is done — a missing event would
        # leave the Analyze button stuck on "Analyzing…".
        await sse_broker.publish(
            "scan_progress", {"status": "all_completed", "branches_scanned": len(results)}
        )
        return results

    if not jira_enabled:
        logger.error("Analyze requires Jira to be configured with valid credentials")
        return await _finish([])

    # Resolve target branches. With a filter, branches come from the DB so
    # operator-repo-discovered versions (not in releases.yaml) work too;
    # without a filter, the active branches from releases.yaml are used.
    if branch_filter:
        filter_set = set(branch_filter)
        res = await db.execute(
            select(ReleaseBranch).where(ReleaseBranch.name.in_(filter_set))
            .order_by(ReleaseBranch.name)
        )
        branches = [b for b in res.scalars().all() if b.active]
        missing = filter_set - {b.name for b in branches}
        if missing:
            logger.warning("No matching active branches in DB for %s", sorted(missing))
        if not branches:
            return await _finish([])
        logger.info("Scanning filtered branches: %s", [b.name for b in branches])
    else:
        branches = []
        for branch_cfg in config.active_branches:
            res = await db.execute(
                select(ReleaseBranch).where(ReleaseBranch.name == branch_cfg.name)
            )
            branch = res.scalar_one_or_none()
            if branch is None:
                logger.warning("Branch %s not in DB, skipping", branch_cfg.name)
                continue
            branches.append(branch)
        logger.info("Scanning all %d active branches", len(branches))

    results: list[ScanRun] = []
    for branch in branches:
        try:
            scan = await discover_from_jira(db, branch)
            results.append(scan)
        except Exception:
            logger.exception("Jira discovery failed for branch %s", branch.name)

    if results:
        await _post_scan_classify_estimate(db, len(results))

    return await _finish(results)


async def _post_scan_classify_estimate(db: AsyncSession, branch_count: int) -> None:
    """Run classification and effort estimation after scan completes."""
    await sse_broker.publish("scan_progress", {"status": "classifying"})
    from src.services.fix_classifier import classify_all
    from src.services.effort_estimator import estimate_all

    try:
        await classify_all(db)
        await sse_broker.publish("scan_progress", {"status": "estimating"})
        await estimate_all(db)
        logger.info("Post-scan classify + estimate completed for %d branches", branch_count)
    except Exception:
        logger.exception("Post-scan classify/estimate failed")
