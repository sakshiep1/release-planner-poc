"""Discover every available CM version from the downstream operator repo.

The openshift operator repo (zstream.rebase_repos.<component>.downstream —
openshift/cert-manager-operator) carries one cert-manager-X.Y branch per
supported CM line, and each branch's Makefile pins:

  BUNDLE_VERSION        the operator product version — the z-stream version
                        this dashboard automates (e.g. 1.18.2)
  CERT_MANAGER_VERSION  the cert-manager operand pin (e.g. v1.18.6)
  ISTIO_CSR_VERSION     the istio-csr operand pin (e.g. v0.14.2)

Reading every branch therefore yields all available CM versions together
with their operator/operand pins, so the UI never has to ask the user to
type a version by hand.

Results are cached in memory: the GitHub API is rate limited (60 req/h
unauthenticated, 5000/h with the GITHUB_TOKEN from zstream.credentials).
Failures back off for FAIL_BACKOFF_S so a rate-limited API is not retried
on every dashboard poll.
"""
from __future__ import annotations

import asyncio
import base64
import logging
import re
import time
from typing import Any

import httpx

from src.core.config import get_settings

logger = logging.getLogger(__name__)

GITHUB_API = "https://api.github.com"
BRANCH_RE = re.compile(r"^cert-manager-(\d+)\.(\d+)$")
SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
CACHE_TTL_S = 600
# After a failure (e.g. 403 rate limit), wait this long before retrying so
# the polling loop does not hammer a rate-limited API every few seconds.
FAIL_BACKOFF_S = 300

_cache: dict[str, Any] = {
    "at": 0.0,
    "rows": [],
    "source": "",
    "error": "",
    "failed_at": 0.0,
}


def _headers() -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    token = get_settings().zstream.credentials.github_token
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _makefile_var(text: str, var: str) -> str:
    """Value of a Makefile assignment, quotes and a leading v stripped."""
    m = re.search(rf"^{re.escape(var)}\s*[?:]?=\s*(\S+)", text, re.MULTILINE)
    if not m:
        return ""
    return m.group(1).strip().strip('"').lstrip("v")


def _semver_key(version: str) -> tuple[int, ...]:
    m = SEMVER_RE.match(version.strip())
    return tuple(int(g) for g in m.groups()) if m else (0, 0, 0)


async def _get_json(client: httpx.AsyncClient, url: str) -> Any:
    resp = await client.get(url, headers=_headers())
    resp.raise_for_status()
    return resp.json()


async def _branch_row(client: httpx.AsyncClient, repo: str, branch: str) -> dict | None:
    """One available version: the Makefile pins of a cert-manager-X.Y branch."""
    try:
        data = await _get_json(
            client, f"{GITHUB_API}/repos/{repo}/contents/Makefile?ref={branch}"
        )
        text = base64.b64decode(data.get("content", "")).decode(errors="replace")
    except Exception as exc:  # noqa: BLE001 - one unreadable branch must not kill the list
        logger.warning("Version discovery: %s Makefile unreadable: %s", branch, exc)
        return None
    version = _makefile_var(text, "BUNDLE_VERSION")
    if not SEMVER_RE.match(version):
        # Newer branches set BUNDLE_VERSION ?= $(DEFAULT_VERSION); the
        # literal X.Y.Z lives in DEFAULT_VERSION.
        version = _makefile_var(text, "DEFAULT_VERSION")
    if not SEMVER_RE.match(version):
        logger.debug("Version discovery: %s has no X.Y.Z BUNDLE_VERSION (%r)", branch, version)
        return None
    return {
        "version": version,
        "branch": branch,
        "cert_manager_version": _makefile_var(text, "CERT_MANAGER_VERSION"),
        "istio_csr_version": _makefile_var(text, "ISTIO_CSR_VERSION"),
    }


async def discover_available_versions(force: bool = False) -> dict:
    """All available CM versions (operator + operand pins), newest first.

    Returns {"versions": [...], "source": "owner/repo", "error": ""}. On
    failure, versions is the last good cache (or empty) and error says why,
    so the UI degrades to the old run-versions-only behaviour.
    """
    if not force and _cache["rows"] and time.monotonic() - _cache["at"] < CACHE_TTL_S:
        return {"versions": _cache["rows"], "source": _cache["source"], "error": ""}

    # Back off after a recent failure: retrying a rate-limited API on every
    # dashboard poll only spams the logs without ever succeeding.
    if (
        not force
        and _cache["failed_at"]
        and time.monotonic() - _cache["failed_at"] < FAIL_BACKOFF_S
    ):
        return {
            "versions": _cache["rows"],
            "source": _cache["source"],
            "error": _cache["error"] or "GitHub discovery failed recently — backing off",
        }

    rebase_repos = get_settings().zstream.rebase_repos
    downstreams = sorted(
        {
            spec.get("downstream", "")
            for spec in rebase_repos.values()
            if spec.get("downstream")
        }
    )
    if not downstreams:
        return {
            "versions": [],
            "source": "",
            "error": "zstream.rebase_repos has no downstream repo configured",
        }

    source = ", ".join(downstreams)
    rows: list[dict] = []
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            for repo in downstreams:
                branches = await _get_json(
                    client, f"{GITHUB_API}/repos/{repo}/branches?per_page=100"
                )
                names = [
                    b.get("name", "")
                    for b in branches
                    if isinstance(b, dict) and BRANCH_RE.match(b.get("name", ""))
                ]
                results = await asyncio.gather(
                    *(_branch_row(client, repo, name) for name in names)
                )
                rows += [r for r in results if r]
    except Exception as exc:  # noqa: BLE001 - rate limit / network: degrade gracefully
        error = f"GitHub discovery failed: {exc}"
        logger.warning(error)
        _cache["failed_at"] = time.monotonic()
        _cache["error"] = error
        if _cache["rows"]:
            return {"versions": _cache["rows"], "source": _cache["source"], "error": error}
        return {"versions": [], "source": source, "error": error}

    rows.sort(key=lambda r: _semver_key(r["version"]), reverse=True)
    _cache.update(
        {"at": time.monotonic(), "rows": rows, "source": source, "error": "", "failed_at": 0.0}
    )
    logger.info("Discovered %d available CM version(s) from %s", len(rows), source)
    return {"versions": rows, "source": source, "error": ""}


# ─── Prefill: live branch metadata for "version-only" run creation ─────────
#
# The same GitHub contents-API pattern, but per release branch, so the Stage 0
# form (and create_run / the release-state.yaml generator) can fill every
# field from the real repos instead of guessing:
#
#   openshift/cert-manager-operator @ cert-manager-X.Y
#     Makefile   CERT_MANAGER_VERSION / ISTIO_CSR_VERSION  (operand pins)
#     bundle/manifests/cert-manager-operator.clusterserviceversion.yaml
#                metadata.name / spec.version / spec.replaces (real upgrade edge)
#   openshift-eng/ocp-build-data @ cert-manager-X.Y
#     group.yml  OCP_TARGET_VERSIONS / vars.GO_LATEST — the same keys
#                check-ocp-build-data.sh compares against, so the generated
#                release-state.yaml matches ART by construction.

OBD_REPO = "openshift-eng/ocp-build-data"
OPERATOR_REPO = "openshift/cert-manager-operator"
OPERATOR_CSV_PATH = "bundle/manifests/cert-manager-operator.clusterserviceversion.yaml"

# branch -> {"at": monotonic, "operator": {...} | None, "obd": {...} | None,
#            "failed_at": monotonic, "error": str}
_detail_cache: dict[str, dict[str, Any]] = {}


_OBD_DEFAULT: dict[str, Any] = {
    "ocp_versions": [], "go_version": "", "name": "",
    "missing": False, "error": "",
}
_OPERATOR_DEFAULT: dict[str, Any] = {
    "upstream_version": "", "istio_csr_version": "",
    "csv_name": "", "replaces_csv": "", "previous_version": "",
    "csv_version": "", "error": "",
}


def _cache_entry(branch: str) -> dict[str, Any]:
    return _detail_cache.setdefault(
        branch, {"at": 0.0, "operator": None, "obd": None, "failed_at": 0.0, "error": ""}
    )


def _detail_cached(branch: str, key: str) -> dict | None:
    """A still-fresh cached payload for `key`, honoring the failure backoff.

    Returns None only when a fresh fetch should be made. During a backoff
    window the last payload is served as-is; if there never was one, a
    default payload carrying the backoff error is served instead so a
    rate-limited API is not retried on every call.
    """
    entry = _cache_entry(branch)
    if _in_backoff_details(branch):
        if entry[key] is not None:
            return entry[key]
        default = dict(_OBD_DEFAULT if key == "obd" else _OPERATOR_DEFAULT)
        default["error"] = entry["error"] or "recent fetch failed — backing off"
        return default
    if entry[key] is not None and time.monotonic() - entry["at"] < CACHE_TTL_S:
        return entry[key]
    return None


def _in_backoff_details(branch: str) -> bool:
    entry = _cache_entry(branch)
    return bool(entry["failed_at"] and time.monotonic() - entry["failed_at"] < FAIL_BACKOFF_S)


async def _fetch_text(client: httpx.AsyncClient, repo: str, branch: str, path: str) -> str:
    """File text from the GitHub contents API (base64 payload), '' if missing."""
    data = await _get_json(client, f"{GITHUB_API}/repos/{repo}/contents/{path}?ref={branch}")
    return base64.b64decode(data.get("content", "")).decode(errors="replace")


def _store_detail(branch: str, key: str, payload: dict, error: str) -> None:
    entry = _cache_entry(branch)
    entry[key] = payload
    if not error:
        entry["failed_at"] = 0.0
        entry["error"] = ""
        entry["at"] = time.monotonic()
    else:
        entry["failed_at"] = time.monotonic()
        entry["error"] = error


def _csv_previous_version(replaces: str) -> str:
    """'cert-manager-operator.v1.19.2' -> '1.19.2'; '' when unparseable."""
    m = re.search(r"v(\d+\.\d+\.\d+)$", (replaces or "").strip())
    return m.group(1) if m else ""


async def fetch_obd_group(branch: str) -> dict:
    """OCP target versions + Go toolchain from ocp-build-data's group.yml.

    Returns {"ocp_versions": [...], "go_version": str, "name": str,
    "missing": bool, "error": str}. Never raises — a failed fetch degrades
    to empty values with a message in "error" so the caller can warn the
    user. "missing" is true only when the group genuinely has no ocp-build
    -data (404 on group.yml), i.e. it needs to be onboarded with ART;
    network/rate-limit failures keep missing=false so they can be retried.
    """
    cached = _detail_cached(branch, "obd")
    if cached is not None:
        return cached
    out: dict[str, Any] = {
        "ocp_versions": [], "go_version": "", "name": "",
        "missing": False, "error": "",
    }
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            text = await _fetch_text(client, OBD_REPO, branch, "group.yml")
        import yaml

        group = yaml.safe_load(text) or {}
        out["ocp_versions"] = [str(v) for v in (group.get("OCP_TARGET_VERSIONS") or [])]
        out["go_version"] = str((group.get("vars") or {}).get("GO_LATEST") or "")
        out["name"] = str(group.get("name") or "")
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            out["missing"] = True
            out["error"] = (
                f"{branch} needs to be onboarded with ART — no group.yml on "
                f"that branch in {OBD_REPO}"
            )
        else:
            out["error"] = f"ocp-build-data fetch failed: {exc}"
        logger.warning("OBD group.yml fetch for %s failed: %s", branch, exc)
    except Exception as exc:  # noqa: BLE001 - rate limit / network: degrade gracefully
        out["error"] = f"ocp-build-data fetch failed: {exc}"
        logger.warning("OBD group.yml fetch for %s failed: %s", branch, exc)
    _store_detail(branch, "obd", out, out["error"])
    return out


async def fetch_operator_branch(branch: str) -> dict:
    """Operand pins + real CSV upgrade edge from the operator branch.

    Returns {"upstream_version", "istio_csr_version", "csv_name",
    "replaces_csv", "previous_version", "error"}.
    """
    cached = _detail_cached(branch, "operator")
    if cached is not None:
        return cached
    out: dict[str, Any] = dict(_OPERATOR_DEFAULT)
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            makefile = await _fetch_text(client, OPERATOR_REPO, branch, "Makefile")
            csv_text = ""
            try:
                csv_text = await _fetch_text(
                    client, OPERATOR_REPO, branch, OPERATOR_CSV_PATH
                )
            except Exception:  # noqa: BLE001 - CSV path may differ per branch; Makefile still works
                logger.debug("CSV unreadable on %s", branch)
        out["upstream_version"] = _makefile_var(makefile, "CERT_MANAGER_VERSION")
        out["istio_csr_version"] = _makefile_var(makefile, "ISTIO_CSR_VERSION")
        # The operator version the branch currently pins (the z-stream base).
        pin = _makefile_var(makefile, "BUNDLE_VERSION")
        if not SEMVER_RE.match(pin):
            pin = _makefile_var(makefile, "DEFAULT_VERSION")
        out["csv_version"] = pin
        if csv_text:
            import yaml

            csv = yaml.safe_load(csv_text) or {}
            out["csv_name"] = str((csv.get("metadata") or {}).get("name") or "")
            spec = csv.get("spec") or {}
            out["replaces_csv"] = str(spec.get("replaces") or "")
            out["previous_version"] = _csv_previous_version(out["replaces_csv"])
            # spec.version is the shipped truth; it wins over the Makefile pin.
            if str(spec.get("version") or "").strip():
                out["csv_version"] = str(spec["version"]).strip()
    except Exception as exc:  # noqa: BLE001 - rate limit / network: degrade gracefully
        out["error"] = f"operator branch fetch failed: {exc}"
        logger.warning("Operator branch fetch for %s failed: %s", branch, exc)
    _store_detail(branch, "operator", out, out["error"])
    return out


def branch_for_version(version: str) -> str:
    """'1.19.3' -> 'cert-manager-1.19'; '' when the minor can't be parsed."""
    parts = version.strip().lstrip("v").split(".")
    if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
        return f"cert-manager-{parts[0]}.{parts[1]}"
    return ""


async def prefill_for_version(version: str) -> dict:
    """Every Stage-0 field for a version, auto-fetched from the real repos.

    Layered: live GitHub data first, then derive_defaults()-style naming
    conventions as fallback, so the caller always gets a complete answer.
    Returns {"branch_name", "channel", "csv_name", "replaces_csv",
    "previous_version", "upstream_version", "istio_csr_version",
    "ocp_versions", "go_version", "sources", "warnings"}.
    """
    from src.services.zstream_pipeline import derive_defaults

    branch = branch_for_version(version)
    derived = derive_defaults(version, branch)
    out: dict[str, Any] = {
        "branch_name": branch,
        "channel": derived.get("channel", ""),
        "csv_name": derived.get("csv_name", ""),
        "replaces_csv": derived.get("replaces_csv", ""),
        "previous_version": derived.get("previous_version", ""),
        "upstream_version": "",
        "istio_csr_version": "",
        "ocp_versions": [],
        "go_version": "",
        "shipped_version": "",
        "obd_missing": False,
        "sources": {},
        "warnings": [],
    }
    if not branch:
        out["warnings"].append(f"cannot derive a cert-manager-X.Y branch from '{version}'")
        return out

    operator, obd = await asyncio.gather(
        fetch_operator_branch(branch), fetch_obd_group(branch)
    )
    if operator["error"]:
        out["warnings"].append(operator["error"])
    else:
        for key in ("upstream_version", "istio_csr_version", "csv_name",
                    "replaces_csv", "previous_version"):
            if operator.get(key):
                out[key] = operator[key]
                out["sources"][key] = f"{OPERATOR_REPO}@{branch}"
        # Informational: what the branch currently ships (CSV spec.version,
        # Makefile pin fallback). Deliberately NOT a blocker — re-running
        # stages for an already-released version must stay possible.
        out["shipped_version"] = operator.get("csv_version") or ""

    if obd["error"]:
        out["warnings"].append(obd["error"])
        if obd.get("missing"):
            out["obd_missing"] = True
    else:
        if obd["ocp_versions"]:
            out["ocp_versions"] = obd["ocp_versions"]
            out["sources"]["ocp_versions"] = f"{OBD_REPO}@{branch} group.yml"
        else:
            # group.yml exists but carries no OCP_TARGET_VERSIONS: the group
            # is not onboarded with ART.
            out["obd_missing"] = True
            out["warnings"].append(
                f"{branch} needs to be onboarded with ART — group.yml in "
                f"{OBD_REPO} has no OCP_TARGET_VERSIONS"
            )
        if obd["go_version"]:
            out["go_version"] = obd["go_version"]
            out["sources"]["go_version"] = f"{OBD_REPO}@{branch} group.yml vars.GO_LATEST"
    return out
