#!/usr/bin/env python3
"""STUB: Analyze chai-bot CVE comments and emit a chai-bot prompt (Step 2).

Reads the CVEs selected in the dashboard (--cve-ids), pulls each tracker's
chai-bot analysis comments, buckets the CVEs, and asks an LLM to produce a
concise system prompt to paste into the Slack chai-bot thread (one PR per
bucket).

Replace with the real script. The dashboard only requires that the final
prompt is emitted as:

    ::artifact:: {"chaibot_prompt": "..."}
"""
from __future__ import annotations

import sys

from _common import artifact, base_parser, log


def main() -> int:
    args = base_parser("Analyze CVE comments and build the chai-bot prompt").parse_args()
    cve_ids = [c.strip() for c in args.cve_ids.split(",") if c.strip()]

    log(f"[cve-analysis] version={args.version or '-'} branch={args.branch or '-'}")
    if not cve_ids:
        log("[cve-analysis] ERROR: no CVEs selected. Pick CVEs first, then run.")
        return 2

    log(f"[cve-analysis] analyzing {len(cve_ids)} selected CVE(s)")
    for i, cve in enumerate(cve_ids, 1):
        log(f"[cve-analysis] ({i}/{len(cve_ids)}) reading chai-bot comments for {cve}")

    log("[cve-analysis] bucketing CVEs by fix strategy")
    log("[cve-analysis] calling LLM to condense the chai-bot system prompt")

    # A real implementation would bucket by the parsed chai-bot verdicts.
    buckets = {"version-bump": cve_ids}
    bucket_lines = "\n".join(
        f"- Bucket '{name}' ({len(ids)} CVEs): {', '.join(ids)}"
        for name, ids in buckets.items()
    )
    prompt = (
        f"[STUB PROMPT — replace with real LLM output]\n\n"
        f"Create one PR per bucket for cert-manager-operator "
        f"{args.version or '<version>'} on branch {args.branch or '<branch>'}.\n\n"
        f"{bucket_lines}\n\n"
        f"For each bucket: open a single PR that resolves all listed CVEs, "
        f"reference the tracker {args.jira_key or '<jira-key>'}, and target "
        f"channel {args.channel or '<channel>'}."
    )

    artifact(chaibot_prompt=prompt, buckets=len(buckets), cve_count=len(cve_ids))
    log("[cve-analysis] STUB — no LLM called. Replace via config.json zstream.scripts.")
    log("[cve-analysis] done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
