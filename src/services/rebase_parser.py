"""Parse rebase_automation.sh output into structured results.

The script (cert-manager-operator PR #445) prints tagged lines like:

    [INFO] Auto-detected OLD_BUNDLE_VERSION: 1.19.2
    [INFO]   cert-manager: 1.19.5 -> 1.19.6
    [WARNING] [DRY RUN] Would update Makefile:
      BUNDLE_VERSION: 1.19.2 -> 1.19.3
    [SUCCESS] Step 2 completed
    [INFO] Step 1: Skipping - cert-manager version unchanged (1.19.6)

This turns that into artifacts the dashboard can render as a summary.
"""
from __future__ import annotations

import re

STEP_TITLES: dict[str, str] = {
    "1": "Bump deps with upstream cert-manager",
    "2": "Update Makefile versions",
    "3": "Update CSV metadata",
    "4": "Manual replacements",
}

_DETECTED_RE = re.compile(
    r"Auto-detected (OLD_[A-Z_]+):\s*(\S*)"
)
_SUMMARY_RE = re.compile(
    r"^\s*(cert-manager|bundle|istio-csr):\s*(\S+)\s*->\s*(\S+)\s*$"
)
_NOCHANGE_RE = re.compile(
    r"^\s*(cert-manager|bundle|istio-csr):\s*(\S+)\s*\(no change\)\s*$"
)
_STEP_DONE_RE = re.compile(r"Step ([1-4]) (completed|committed)")
_STEP_SKIP_RE = re.compile(r"Step ([1-4]): Skipping\s*-\s*(.+)")
_STEP_START_RE = re.compile(r"Step ([1-4]):\s*(.+)")
_VAR_CHANGE_RE = re.compile(
    r"^\s*([A-Z_]+):\s*(\S+)\s*->\s*(\S+)\s*$"
)
_MODIFIED_FILE_RE = re.compile(r"^\s{2}(\S+\.(?:ya?ml|go|mod|sum|md|json|Makefile))\s*$")


def _clean(line: str) -> str:
    """Drop the [LEVEL] tag so the body can be matched."""
    return re.sub(r"^\[(INFO|SUCCESS|WARNING|ERROR)\]\s*", "", line.strip())


def parse_rebase_log(log: str) -> dict:
    """Extract a structured summary from a rebase_automation.sh run."""
    detected: dict[str, str] = {}
    versions: list[dict] = []
    steps: dict[str, dict] = {}
    planned: list[str] = []
    modified: list[str] = []
    errors: list[str] = []
    dry_run = False

    for raw in log.splitlines():
        line = raw.rstrip()
        body = _clean(line)

        if "[DRY RUN]" in line:
            dry_run = True

        if line.strip().startswith("[ERROR]"):
            errors.append(body)

        m = _DETECTED_RE.search(body)
        if m:
            detected[m.group(1)] = m.group(2)
            continue

        m = _SUMMARY_RE.match(body)
        if m:
            entry = {"component": m.group(1), "from": m.group(2), "to": m.group(3)}
            if entry not in versions:
                versions.append(entry)
            continue

        m = _NOCHANGE_RE.match(body)
        if m:
            entry = {"component": m.group(1), "from": m.group(2), "to": m.group(2)}
            if entry not in versions:
                versions.append(entry)
            continue

        m = _STEP_SKIP_RE.search(body)
        if m:
            steps[m.group(1)] = {"status": "skipped", "detail": m.group(2).strip()}
            continue

        m = _STEP_DONE_RE.search(body)
        if m:
            cur = steps.get(m.group(1), {})
            if cur.get("status") != "skipped":
                steps[m.group(1)] = {
                    "status": "completed",
                    "detail": cur.get("detail", ""),
                }
            continue

        m = _STEP_START_RE.search(body)
        if m and m.group(1) not in steps:
            steps[m.group(1)] = {"status": "running", "detail": m.group(2).strip()}
            continue

        # Indented key: old -> new lines inside a [DRY RUN] block.
        if dry_run and _VAR_CHANGE_RE.match(line) and not line.strip().startswith("["):
            text = line.strip()
            if text not in planned:
                planned.append(text)
            continue

        m = _MODIFIED_FILE_RE.match(line)
        if m and m.group(1) not in modified:
            modified.append(m.group(1))

    # In dry-run mode the script returns early from each step without the
    # "completed" line, so a step that started and never failed is "planned".
    if dry_run and not errors:
        for info in steps.values():
            if info["status"] == "running":
                info["status"] = "planned"

    return {
        "dry_run": dry_run,
        "detected_versions": detected,
        "version_changes": versions,
        "steps": [
            {"step": k, "title": STEP_TITLES.get(k, f"Step {k}"), **v}
            for k, v in sorted(steps.items())
        ],
        "planned_changes": planned,
        "modified_files": modified,
        "errors": errors,
    }
