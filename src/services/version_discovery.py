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
