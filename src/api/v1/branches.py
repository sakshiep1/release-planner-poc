from __future__ import annotations

import logging
import re

from fastapi import APIRouter

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from src.core.dependencies import DBSession
from src.models.branch import ReleaseBranch
from src.models.fix import BranchCVE, FixType
from src.schemas.branch import BranchOut
from src.services.config_loader import get_releases_config

router = APIRouter(prefix="/branches", tags=["branches"])

logger = logging.getLogger(__name__)

_BRANCH_RE = re.compile(r"^cert-manager-(\d+)\.(\d+)$")


def _minor_key(name_or_version: str) -> tuple[int, int] | None:
    """('cert-manager-1.21' | '1.21') -> (1, 21); None when unparseable."""
    text = (name_or_version or "").strip()
    m = _BRANCH_RE.match(text)
    if m:
        return (int(m.group(1)), int(m.group(2)))
    parts = text.split(".")
    if len(parts) == 2 and all(p.isdigit() for p in parts):
        return (int(parts[0]), int(parts[1]))
    return None


def _eol_minor(config) -> tuple[int, int] | None:
    """Newest (major, minor) among releases.yaml branches past support_end.

    This is the last EOL release version: everything at or below it is
    retired, and only newer versions are offered in the dropdowns.
    Returns None when no configured branch is EOL yet (nothing is hidden).
    """
    from datetime import date

    today = date.today()
    minors = [
        m
        for bc in config.branches
        if bc.support_end and bc.support_end < today
        for m in [_minor_key(bc.name) or _minor_key(bc.cert_manager_version)]
        if m
    ]
    return max(minors) if minors else None


@router.get("", response_model=list[BranchOut])
async def list_branches(db: DBSession):
    result = await db.execute(select(ReleaseBranch).order_by(ReleaseBranch.name))
    branches = list(result.scalars().all())

    out = []
    for b in branches:
        # Count CVEs and effort for this branch
        bcve_result = await db.execute(
            select(BranchCVE).where(BranchCVE.branch_id == b.id)
        )
        bcves = list(bcve_result.scalars().all())
        cve_count = len([bc for bc in bcves if bc.fix_type != FixType.NOT_APPLICABLE])
        total_effort = sum(bc.effort_hours for bc in bcves) / 8.0

        out.append(BranchOut(
            id=b.id,
            name=b.name,
            ocp_version=b.ocp_version,
            cert_manager_version=b.cert_manager_version,
            support_start=b.support_start,
            support_end=b.support_end,
            is_eus=b.is_eus,
            active=b.active,
            cve_count=cve_count,
            total_effort_days=round(total_effort, 1),
        ))
    return out


@router.post("/sync")
async def sync_branches(db: DBSession):
    """Sync branches into the database.

    Two sources, merged by name:
      1. releases.yaml — carries the rich metadata (OCP version, support
         dates, EUS flag).
      2. The downstream operator repo (GitHub) — every cert-manager-X.Y
         branch, discovered live, so the dashboard is not limited to the
         versions hardcoded in releases.yaml.

    Only versions NEWER than the last EOL release are kept: releases.yaml
    says which lines passed their support_end, and every discovered
    branch at or below that version is dropped (not inserted, and
    deactivated if it was synced earlier) so the dropdowns only offer
    post-EOL versions.
    """
    from src.services.version_discovery import discover_available_versions

    config = get_releases_config()
    synced = 0

    result = await db.execute(select(ReleaseBranch))
    existing_by_name = {b.name: b for b in result.scalars().all()}

    for bc in config.branches:
        existing = existing_by_name.get(bc.name)
        if existing is None:
            branch = ReleaseBranch(
                name=bc.name,
                ocp_version=bc.ocp_version,
                cert_manager_version=bc.cert_manager_version,
                support_start=bc.support_start,
                support_end=bc.support_end,
                is_eus=bc.is_eus,
                active=True,
            )
            db.add(branch)
            existing_by_name[bc.name] = branch
            synced += 1
        else:
            existing.ocp_version = bc.ocp_version
            existing.cert_manager_version = bc.cert_manager_version
            existing.support_start = bc.support_start
            existing.support_end = bc.support_end
            existing.is_eus = bc.is_eus
            existing.active = True

    # Merge the branches discovered on the operator repo, but only the
    # ones newer than the last EOL release (releases.yaml support_end).
    eol_minor = _eol_minor(config)
    config_branch_names = {bc.name for bc in config.branches}
    discovered = await discover_available_versions()
    if discovered.get("error"):
        logger.warning("Branch sync: %s", discovered["error"])
    for row in discovered.get("versions", []):
        name = row.get("branch", "")
        minor = _minor_key(name) if name else None
        if not minor:
            continue
        pre_eol = bool(eol_minor and minor <= eol_minor)
        existing = existing_by_name.get(name)
        if existing is not None:
            if pre_eol and name not in config_branch_names:
                # Pre-EOL line discovered earlier: retire it.
                existing.active = False
            elif name in config_branch_names:
                pass  # releases.yaml governs config branches (set above)
            else:
                existing.active = True  # every post-EOL line stays visible
            continue
        if pre_eol:
            # Pre-EOL line: do not add it at all.
            continue
        branch = ReleaseBranch(
            name=name,
            ocp_version="",
            cert_manager_version=f"{minor[0]}.{minor[1]}",
            support_start=None,
            support_end=None,
            is_eus=False,
            active=True,
        )
        db.add(branch)
        existing_by_name[name] = branch
        synced += 1

    try:
        await db.commit()
    except IntegrityError:
        # Concurrent sync requests can race on first insert — retry as update-only.
        await db.rollback()
        result = await db.execute(select(ReleaseBranch))
        existing_by_name = {b.name: b for b in result.scalars().all()}
        synced = 0
        for bc in config.branches:
            existing = existing_by_name.get(bc.name)
            if existing is None:
                continue
            existing.ocp_version = bc.ocp_version
            existing.cert_manager_version = bc.cert_manager_version
            existing.support_start = bc.support_start
            existing.support_end = bc.support_end
            existing.is_eus = bc.is_eus
            existing.active = bc.active
        await db.commit()

    return {"synced": synced, "total": len(config.branches)}


@router.get("/config")
async def get_config():
    """Return the current releases.yaml config as JSON."""
    from src.core.config import get_settings

    config = get_releases_config()
    settings = get_settings()
    return {
        "repository": config.repository.model_dump(),
        "jira": {
            **config.jira.model_dump(),
            "url": settings.jira.url,
        },
        "branches": [b.model_dump(mode="json") for b in config.branches],
        "effort_defaults": config.effort_defaults.model_dump(),
        "urgency_rules": config.urgency_rules.model_dump(),
    }
