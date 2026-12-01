#!/usr/bin/env python3
"""Check whether a rebase is available for each cert-manager component.

Read-only discovery. For every configured component it compares the newest
upstream release tag with the version currently pinned downstream, and
reports whether a rebase is available plus the version to rebase onto.

This runs BEFORE the release tracker is filled in: its output is what tells
you the cert-manager / istio-csr versions for this z-stream.

Usage:
  check_rebase.py --config config.json [--branch cert-manager-1.19]
                  [--component cert-manager]

Emits:
  ::artifact:: {"components": [...], "rebase_available": true, ...}
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

GITHUB_API = "https://api.github.com"
SEMVER_TAG = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


def log(msg: str) -> None:
    print(msg, flush=True)


def artifact(**kwargs) -> None:
    print(f"::artifact:: {json.dumps(kwargs)}", flush=True)


def _get(url: str, token: str) -> object | None:
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        log(f"[ERROR] GitHub {exc.code} for {url}")
    except Exception as exc:  # noqa: BLE001
        log(f"[ERROR] {type(exc).__name__}: {exc}")
    return None


def parse_semver(tag: str) -> tuple[int, int, int] | None:
    m = SEMVER_TAG.match(tag.strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def latest_upstream(repo: str, token: str, minor: str = "") -> str:
    """Newest semver tag in `repo`, optionally constrained to a X.Y line."""
    tags = _get(f"{GITHUB_API}/repos/{repo}/tags?per_page=100", token)
    if not isinstance(tags, list):
        return ""

    best: tuple[int, int, int] | None = None
    best_tag = ""
    for t in tags:
        name = t.get("name", "") if isinstance(t, dict) else ""
        parsed = parse_semver(name)
        if not parsed:
            continue
        if minor and f"{parsed[0]}.{parsed[1]}" != minor:
            continue
        if best is None or parsed > best:
            best, best_tag = parsed, name
    return best_tag


def current_downstream(repo: str, branch: str, var: str, token: str) -> str:
    """Read a version variable out of the downstream Makefile."""
    url = f"{GITHUB_API}/repos/{repo}/contents/Makefile?ref={branch}"
    data = _get(url, token)
    if not isinstance(data, dict):
        return ""
    import base64

    try:
        text = base64.b64decode(data.get("content", "")).decode(errors="replace")
    except Exception:  # noqa: BLE001
        return ""
    m = re.search(rf"^{re.escape(var)}\s*[?:]?=\s*(\S+)", text, re.MULTILINE)
    return m.group(1).strip().strip('"') if m else ""


def main() -> int:
    ap = argparse.ArgumentParser(description="Check rebase availability")
    ap.add_argument("--config", default="", help="Path to config.json")
    ap.add_argument("--branch", default="", help="Downstream release branch")
    ap.add_argument("--minor", default="", help="Constrain upstream to X.Y line")
    ap.add_argument("--component", default="", help="Only check this component")
    args = ap.parse_args()

    if not args.config or not os.path.exists(args.config):
        log("[ERROR] --config path to config.json is required")
        return 2

    with open(args.config) as f:
        cfg = json.load(f)
    components = (cfg.get("zstream", {}).get("rebase_repos") or {})
    token = os.environ.get("GITHUB_TOKEN", "")

    if not components:
        log("[ERROR] No zstream.rebase_repos configured in config.json")
        return 2
    if not token:
        log("[WARNING] GITHUB_TOKEN not set — API rate limits are low")

    log(f"[INFO] Checking rebase availability (branch={args.branch or '-'})")
    results = []
    any_available = False

    for name, spec in components.items():
        if args.component and args.component != name:
            continue
        upstream = spec.get("upstream", "")
        downstream = spec.get("downstream", "")
        var = spec.get("makefile_var", "")
        branch = args.branch or spec.get("branch", "")
        minor = args.minor or spec.get("minor", "")

        if not upstream:
            log(f"[WARNING] {name}: no upstream repo configured, skipped")
            continue

        latest = latest_upstream(upstream, token, minor)
        current = (
            current_downstream(downstream, branch, var, token)
            if downstream and var and branch
            else ""
        )

        lat_p, cur_p = parse_semver(latest), parse_semver(current)
        available = bool(lat_p and cur_p and lat_p > cur_p) or bool(
            latest and not current
        )
        any_available = any_available or available

        state = (
            "REBASE AVAILABLE" if available
            else "up to date" if latest and current
            else "unknown"
        )
        log(
            f"[INFO]   {name:24} current={current or '?':12} "
            f"latest={latest or '?':12} {state}"
        )
        results.append({
            "name": name,
            "upstream_repo": upstream,
            "downstream_repo": downstream,
            "current": current.lstrip("v"),
            "latest": latest.lstrip("v"),
            "rebase_available": available,
        })

    if not results:
        log("[ERROR] No components checked")
        return 1

    log(
        f"[SUCCESS] Checked {len(results)} component(s) — "
        f"{'rebase available' if any_available else 'all up to date'}"
    )
    artifact(components=results, rebase_available=any_available)
    return 0


if __name__ == "__main__":
    sys.exit(main())
