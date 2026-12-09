"""release-state.yaml management for the automation/ workspace.

The ART scripts are all driven by `releases/<release>/release-state.yaml`
(schema v2). This module renders that file from a ZStreamRun and resolves
paths inside the automation repo.
"""
from __future__ import annotations

import logging
from pathlib import Path

from src.core.config import get_settings
from src.services.script_runner import automation_root

logger = logging.getLogger(__name__)

# Phase order as defined by schema v2 / ART-COMPLETE-AUTOMATION.md
ART_PHASES: tuple[str, ...] = (
    "art_contract",
    "cve_prs",
    "version_bump",
    "art_files",
    "ocp_build_data",
    "art_build",
    "dashboard",
    "stage_release",
    "stage_green",
    "qe",
    "shipment_mr",
    "prod",
    "jira",
)


def release_id(version: str) -> str:
    """'1.19.3' -> 'cm-1.19.3' (already-prefixed ids pass through)."""
    v = version.strip()
    return v if v.startswith("cm-") else f"cm-{v}"


def state_path(version: str) -> Path:
    """Absolute path of the release-state.yaml for this version."""
    return automation_root() / "releases" / release_id(version) / "release-state.yaml"


def state_exists(version: str) -> bool:
    return state_path(version).exists()


def read_state(version: str) -> str:
    p = state_path(version)
    return p.read_text() if p.exists() else ""


def write_state(version: str, content: str) -> Path:
    """Write the state file, creating releases/<release>/ as needed."""
    p = state_path(version)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
    logger.info("Wrote release state %s", p)
    return p


def _minor(version: str) -> str:
    parts = version.lstrip("v").split(".")
    return f"{parts[0]}.{parts[1]}" if len(parts) >= 2 else version


def go_version_for(branch_name: str) -> str:
    """Go major.minor for a release branch from zstream.go_versions in config.

    e.g. {"cert-manager-1.19": "1.25"}; "" when not configured.
    """
    try:
        return str(get_settings().zstream.go_versions.get(branch_name, "")).strip()
    except Exception:  # noqa: BLE001 - settings unavailable (e.g. tests)
        return ""


def render_state(run, go_version: str = "") -> str:
    """Render a schema v2 release-state.yaml from a ZStreamRun.

    Values the dashboard does not know are emitted as nulls/empties rather
    than <PLACEHOLDER>, so the file is a valid live state the ART scripts
    will accept once the operator versions are filled in. `go_version`
    (from ocp-build-data group.yml) overrides the config map when given.
    """
    import json
    from datetime import datetime, timezone

    version = run.version.lstrip("v")
    minor = _minor(version)
    prev = (run.previous_version or "").lstrip("v")
    ocp = json.loads(run.ocp_versions_json or "[]")
    channels = [run.channel] if run.channel else [f"stable-v{minor}"]
    selected = json.loads(run.selected_cve_ids_json or "[]")

    def yaml_list(items: list[str], indent: str = "  ") -> str:
        if not items:
            return " []"
        return "\n" + "\n".join(f'{indent}- "{i}"' for i in items)

    # Schema v2 requires `type` on every cves_to_fix entry. direct_bump is the
    # common case; the comment flags it for review (replace_sustaining,
    # go_stdlib, rpm, false_positive, deferred are the alternatives).
    cves_block = " []"
    if selected:
        cves_block = "\n" + "\n".join(
            f"  - id: {c}\n    type: direct_bump   # confirm: direct_bump | "
            "replace_sustaining | go_stdlib | rpm | false_positive | deferred"
            for c in selected
        )

    # The schema requires strings here, so emit TODO markers rather than null
    # for values the dashboard cannot know. They are not <PLACEHOLDER> style,
    # so the scripts still treat the file as live; fill them before running.
    todo = "TODO"
    jira = run.jira_key or todo

    def ver(value: str | None) -> str:
        value = (value or "").strip()
        return value if value else todo

    # current = what is shipped now, new = this z-stream's target. The rebase
    # check fills previous_* (current pin) and *_version (z-stream target).
    cm_new = ver(getattr(run, "upstream_version", ""))
    cm_cur = ver(getattr(run, "previous_upstream_version", "") or getattr(run, "upstream_version", ""))
    csr_new = ver(getattr(run, "istio_csr_version", ""))
    csr_cur = ver(getattr(run, "previous_istio_csr_version", "") or getattr(run, "istio_csr_version", ""))
    operator_prev = f"v{prev}" if prev else todo

    # Go toolchain differs per stream; the generate step passes the value read
    # from ocp-build-data group.yml (vars.GO_LATEST) — the same key
    # check-ocp-build-data.sh compares with. Falls back to the config map,
    # then TODO.
    go_version = (go_version or "").strip() or go_version_for(
        run.branch_name or f"cert-manager-{minor}"
    ) or todo
    go_builder = f"rhel_9.4_golang_{go_version}" if go_version != todo else todo

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    phases = "\n\n".join(
        f"  {name}:\n    status: pending\n    completed_at: null\n"
        f"    approved_by: null"
        for name in ART_PHASES
    )

    deps = "\n".join(
        f"  {ART_PHASES[i]}: [{ART_PHASES[i - 1]}]"
        for i in range(1, len(ART_PHASES))
    )

    return f"""# Generated by the Release Planner dashboard.
# Schema v2 — ART path (CM-1543). Fields known before the ART build are
# pre-filled from the operator repo and ocp-build-data; only the post-build
# fields (shipment_mr_url, qe_report) and the cves_to_fix types need review.
# The ART scripts refuse files containing <PLACEHOLDER> values.

schema_version: "2"

release: {release_id(version)}
art_group: cert-manager-{minor}
art_branch: {run.branch_name or f"cert-manager-{minor}"}
branch: release-{minor}
operator_branch: {run.branch_name or f"cert-manager-{minor}"}
go_version: "{go_version}"
go_builder: {go_builder}
jira_ticket: {jira}
created_at: "{now}"
updated_at: "{now}"

channels:{yaml_list(channels)}

ocp_versions:{yaml_list([str(o) for o in ocp])}

catalog_versions:{yaml_list([f"v{o}" for o in ocp])}

shipment_mr_url: null
qe_report: null

versions:
  # Operand image tags (e.g. v1.19.6-2) differ from upstream versions — check
  # them against the registry before running the ART scripts.
  jetstack-cert-manager:
    current: {cm_cur}
    new: {cm_new}
  jetstack-cert-manager-acmesolver:
    current: {cm_cur}
    new: {cm_new}
  cert-manager-istio-csr:
    current: {csr_cur}
    new: {csr_new}
  cert-manager-operator:
    current: {operator_prev}
    new: v{version}
  cert-manager-operator-bundle:
    current: {operator_prev}
    new: v{version}

cves_to_fix:{cves_block}

phase_dependencies:
{deps}

phases:
{phases}
"""
