"""Shared helpers for z-stream automation stub scripts.

Replace these stubs with the real scripts by pointing the paths in
`config.json` → `zstream.scripts` at the real implementations. The only
contract the dashboard relies on is:

  * accept --version / --branch / --jira-key / --channel
  * write human-readable progress to stdout (streamed live to the UI)
  * optionally emit `::artifact:: {"pr_url": "..."}` lines
  * exit 0 on success, non-zero on failure
"""
from __future__ import annotations

import argparse
import json
import sys
import time


def base_parser(description: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--version", default="", help="Operator product version, e.g. 1.18.2")
    parser.add_argument("--branch", default="", help="Release branch, e.g. cert-manager-1.18")
    parser.add_argument("--jira-key", default="", help="Release tracker Jira key")
    parser.add_argument("--channel", default="", help="OLM channel, e.g. stable-v1.18")
    parser.add_argument("--config", default="", help="Path to config.json")
    parser.add_argument(
        "--cve-ids",
        default="",
        help="Comma-separated CVE IDs selected for this release",
    )
    return parser


def log(message: str) -> None:
    print(message, flush=True)


def artifact(**kwargs) -> None:
    """Emit a structured artifact consumed by the dashboard."""
    print(f"::artifact:: {json.dumps(kwargs)}", flush=True)


def run_stub(name: str, steps: list[str], args, artifacts: dict | None = None) -> int:
    log(f"[{name}] starting")
    log(f"[{name}] version={args.version or '-'} branch={args.branch or '-'} "
        f"channel={args.channel or '-'} jira={args.jira_key or '-'}")
    for i, step in enumerate(steps, 1):
        log(f"[{name}] ({i}/{len(steps)}) {step}")
        time.sleep(0.3)
    if artifacts:
        artifact(**artifacts)
    log(f"[{name}] STUB — no real work performed. Replace via config.json "
        f"zstream.scripts.")
    log(f"[{name}] done")
    return 0


def main(name: str, description: str, steps: list[str], artifacts: dict | None = None) -> None:
    args = base_parser(description).parse_args()
    sys.exit(run_stub(name, steps, args, artifacts))
