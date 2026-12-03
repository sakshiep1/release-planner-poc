#!/usr/bin/env python3
"""Analyze chai-bot CVE comments and emit the triage output (Step 2).

Reads the CVEs selected in the dashboard (--cve-ids), pulls each tracker's
latest chai-bot analysis comment (author ship-help-jira@redhat.com) from
Jira, then follows the `zstream-cve-triage` skill to:

  * categorize EVERY selected CVE into exactly one fix bucket, and
  * produce the prompt another agent runs to raise the PR(s) to `main`.

The LLM is driven by a dedicated system prompt + the skill (config `llm.*`,
see src/core/config.py). The API key is left empty in config.json.template; fill
`llm.api_key` in config.json (or set LLM_API_KEY) and `llm.enabled: true`. When
the LLM is not configured, this script falls back to deterministic local
bucketing so the pipeline still completes.

The dashboard consumes the final artifact line:

    ::artifact:: {"chaibot_prompt": "...", "buckets": {...}}
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

# Scripts run with cwd=scripts/; add the project root so `import src...` works.
_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from _common import artifact, base_parser, log

# The chai-bot service account that posts the analysis comment on each
# Vulnerability tracker. Configured in config.json (jira.chaibot_author);
# the CHAIBOT_JIRA_AUTHOR env var overrides it. It is matched
# case-insensitively against the comment author's emailAddress / name /
# accountId / displayName (Jira Cloud often hides the email address, so any
# of these fields can carry the identifier).
_DEFAULT_CHAIBOT_AUTHOR = "ship-help-jira@redhat.com"


def _chaibot_author() -> str:
    """chai-bot Jira account: env var > config.json jira.chaibot_author > default."""
    override = os.environ.get("CHAIBOT_JIRA_AUTHOR", "").strip()
    if override:
        return override
    try:
        from src.core.config import get_settings

        return (
            (get_settings().jira.chaibot_author or "").strip()
            or _DEFAULT_CHAIBOT_AUTHOR
        )
    except Exception:  # noqa: BLE001 - config problems must not break the script
        return _DEFAULT_CHAIBOT_AUTHOR

BUCKET_KEYS = [
    "version-bump",
    "trivial-backport",
    "non-trivial-backport",
    "needs-review",
    "not-affected",
]


def _empty_buckets() -> dict[str, list[str]]:
    return {k: [] for k in BUCKET_KEYS}

def _jira_project() -> str:
    """Jira project holding the Vulnerability trackers (config jira.project_key)."""
    try:
        from src.core.config import get_settings

        return (get_settings().jira.project_key or "").strip()
    except Exception:  # noqa: BLE001 - config problems must not break the script
        return ""


def _vulnerability_jql(cve_ids: list[str], branch: str = "", project: str = "") -> str:
    """JQL for the selected CVEs' Vulnerability tracker tickets.

    Jira's ``~`` operator takes a SINGLE operand: ``summary ~ ("a", "b")``
    silently matches nothing (verified against redhat.atlassian.net), so the
    CVEs must become an OR chain of one ``summary ~`` clause each.
    """
    or_clauses = " OR ".join(f'summary ~ "{c}"' for c in cve_ids)
    jql = f"issuetype = Vulnerability AND ({or_clauses})"
    if project:
        jql = f'project = "{project}" AND {jql}'
    if branch:
        jql += f' AND summary ~ "{branch}"'
    return jql


def _gather_chaibot_context(cve_ids: list[str], branch: str) -> dict[str, dict]:
    """Best-effort: pull Jira Vulnerability data + chai-bot comments per CVE.

    Returns {cve_id: {jira_key, severity, cvss_score, status, affected_image,
    upstream_component, comments}}. Network/credential failures degrade to an
    empty context so the script still runs offline.
    """
    context: dict[str, dict] = {c: {} for c in cve_ids}
    try:
        import asyncio

        from src.services.jira_discovery import (
            _VULN_FIELDS,
            _get_jira_credentials,
            _query_jira_rest,
            fetch_issue_comments,
            parse_vulnerability_ticket,
        )
    except Exception as exc:  # noqa: BLE001 - offline / import issues are non-fatal
        log(f"[cve-analysis] Jira context unavailable ({exc}); using CVE IDs only")
        return context

    jira_url, api_token, email = _get_jira_credentials()
    if not (jira_url and api_token and email):
        log("[cve-analysis] Jira credentials not set; using CVE IDs only")
        return context

    # Ticket fields only — the chai-bot analysis comes from each ticket's
    # dedicated comments endpoint (the search-embedded comment field can be
    # truncated and is not reliably attributable to an author).
    fields = list(_VULN_FIELDS)
    jql = _vulnerability_jql(cve_ids, branch, _jira_project())

    async def _run() -> list:
        return await _query_jira_rest(
            jql, jira_url, api_token, email, max_results=200, fields=fields,
        )

    async def _fetch_comments(jira_keys: list[str]) -> dict[str, list]:
        """Full comment list per ticket, straight from each Jira ticket."""
        results = await asyncio.gather(
            *(fetch_issue_comments(jira_url, api_token, email, k) for k in jira_keys),
            return_exceptions=True,
        )
        out: dict[str, list] = {}
        for key, res in zip(jira_keys, results):
            if isinstance(res, Exception):
                log(f"[cve-analysis] comments for {key} unavailable ({res})")
                out[key] = []
            else:
                out[key] = res
        return out

    try:
        issues = asyncio.run(_run())
    except Exception as exc:  # noqa: BLE001 - surface but keep going with no context
        log(f"[cve-analysis] Jira query failed ({exc}); using CVE IDs only")
        return context

    tickets = []
    for issue in issues:
        ticket = parse_vulnerability_ticket(issue)
        if ticket is not None and ticket.cve_id in context:
            tickets.append((issue, ticket))

    # Latest chai-bot comment per ticket (author CHAIBOT_AUTHOR).
    comments_by_key: dict[str, list] = {}
    keys = [issue.get("key", "") for issue, _ in tickets if issue.get("key")]
    if keys:
        try:
            comments_by_key = asyncio.run(_fetch_comments(keys))
        except Exception as exc:  # noqa: BLE001 - analysis text is best-effort
            log(f"[cve-analysis] comment fetch failed ({exc}); no chai-bot text")

    for _issue, ticket in tickets:
        analysis = _pick_chaibot_comment(comments_by_key.get(ticket.jira_key, []))
        context[ticket.cve_id] = {
            "jira_key": ticket.jira_key,
            "severity": ticket.severity,
            "cvss_score": ticket.cvss_score,
            "status": ticket.status,
            "affected_image": ticket.affected_image,
            "upstream_component": ticket.upstream_component,
            "comments": analysis or "",
        }
    return context


def _author_matches(author: object) -> bool:
    """True when a comment author is the chai-bot service account."""
    if not isinstance(author, dict):
        return False
    wanted = _chaibot_author().strip().lower()
    return any(
        isinstance(author.get(key), str) and author[key].strip().lower() == wanted
        for key in ("emailAddress", "name", "accountId", "displayName")
    )


def _is_label_note(text: str) -> bool:
    """True for chai-bot bookkeeping comments ("Labels added [...] ...")."""
    lowered = text.lstrip().lower()
    return lowered.startswith("labels added") or lowered.startswith("labels removed")


def _pick_chaibot_comment(comments: list) -> str | None:
    """Latest chai-bot analysis comment, flattened to plain text.

    Only comments authored by the chai-bot service account count. Label
    bookkeeping notes ("Labels added [ai-cve-analyzed] … via Chai Bot") are
    skipped — they are posted right after the real analysis but are not one.
    When the bot analyzed more than once (e.g. after a CVSS change), only the
    newest analysis is used so the triage never sees an outdated verdict.
    """
    chaibot = [
        c for c in comments if isinstance(c, dict) and _author_matches(c.get("author"))
    ]
    analyses: list[tuple[str, str]] = []
    for c in chaibot:
        text = _adf_to_text(c.get("body")).strip()
        if not text or _is_label_note(text):
            continue
        analyses.append((str(c.get("created") or ""), text))
    if not analyses:
        return None
    created, text = max(analyses, key=lambda pair: pair[0])
    return f"{text}\n(chai-bot analysis posted {created[:10]})" if created else text


# ADF block-level nodes: siblings of these are separated by newlines so the
# flattened chai-bot analysis keeps its structure (headings, paragraphs,
# list items) instead of running together on one line.
_ADF_BLOCKS = {
    "paragraph", "heading", "rule", "codeBlock", "bulletList", "orderedList",
    "listItem", "blockquote", "mediaSingle", "table", "tableRow", "tableCell",
}


def _adf_to_text(node) -> str:
    """Recursively extract text from an Atlassian Document Format node."""
    if node is None:
        return ""
    if isinstance(node, str):
        return node
    if isinstance(node, list):
        parts = [p for p in (_adf_to_text(n) for n in node) if p]
        sep = "\n" if any(
            isinstance(n, dict) and n.get("type") in _ADF_BLOCKS for n in node
        ) else ""
        return sep.join(parts)
    if isinstance(node, dict):
        if node.get("type") == "text":
            return str(node.get("text", ""))
        return _adf_to_text(node.get("content"))
    return ""


def _build_user_message(args, cve_ids: list[str], context: dict[str, dict]) -> str:
    """Assemble the user turn: release metadata + per-CVE chai-bot analysis."""
    lines = [
        "Triage the following CVEs for a cert-manager-operator z-stream release.",
        f"Operator version: {args.version or '<unknown>'}",
        f"Release branch:   {args.branch or '<unknown>'}",
        f"OLM channel:      {args.channel or '<unknown>'}",
        f"Release tracker:  {args.jira_key or '<unknown>'}",
        "",
        f"Selected CVEs ({len(cve_ids)}):",
    ]
    for cve in cve_ids:
        ctx = context.get(cve, {})
        header = f"- {cve}"
        if ctx.get("jira_key"):
            header += f" ({ctx['jira_key']})"
        if ctx.get("severity"):
            header += f" severity={ctx['severity']}"
        if ctx.get("cvss_score") is not None:
            header += f" cvss={ctx['cvss_score']}"
        if ctx.get("upstream_component"):
            header += f" component={ctx['upstream_component']}"
        lines.append(header)
        comments = ctx.get("comments")
        if comments:
            lines.append("  chai-bot analysis:")
            for cl in comments.splitlines():
                lines.append(f"    {cl}")
        else:
            lines.append("  chai-bot analysis: (none available)")
    return "\n".join(lines)


def _parse_llm_artifact(text: str | None) -> dict | None:
    """Pull the `::artifact:: {...}` JSON the LLM emitted, if present."""
    if not text:
        return None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("::artifact::"):
            payload = line[len("::artifact::"):].strip()
            try:
                parsed = json.loads(payload)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                return None
    return None


def _normalize_buckets(raw: dict, cve_ids: list[str]) -> dict[str, list[str]]:
    """Force the LLM buckets onto all 5 keys with 100% coverage, no duplicates."""
    buckets = _empty_buckets()
    seen: set[str] = set()
    for key in BUCKET_KEYS:
        for cve in raw.get(key, []) or []:
            if cve in cve_ids and cve not in seen:
                buckets[key].append(cve)
                seen.add(cve)
    # Any CVE the model forgot lands in needs-review so nothing is dropped.
    for cve in cve_ids:
        if cve not in seen:
            buckets["needs-review"].append(cve)
    return buckets



def _run_with_llm(args, cve_ids: list[str], context: dict[str, dict]) -> dict | None:
    """Call the triage LLM via the dedicated system prompt + skill."""
    try:
        from src.services import llm_client
    except Exception as exc:  # noqa: BLE001
        log(f"[cve-analysis] LLM client import failed ({exc}); using fallback")
        return None

    if not llm_client.is_configured():
        log("[cve-analysis] LLM not configured (set llm.enabled + llm.api_key + "
            "llm.model); using deterministic fallback")
        return None

    log("[cve-analysis] calling triage LLM with the zstream-cve-triage skill")
    system_message = llm_client.build_system_message()
    user_message = _build_user_message(args, cve_ids, context)
    try:
        reply = llm_client.complete(system_message, user_message)
    except Exception as exc:  # noqa: BLE001 - never fail the stage on LLM errors
        log(f"[cve-analysis] LLM call failed ({exc}); using deterministic fallback")
        return None

    parsed = _parse_llm_artifact(reply)
    if not parsed:
        log("[cve-analysis] LLM reply had no valid ::artifact:: line; using fallback")
        return None

    buckets = _normalize_buckets(parsed.get("buckets", {}), cve_ids)
    prompt = parsed.get("chaibot_prompt") or reply.strip()
    log("[cve-analysis] triage LLM returned buckets + chai-bot prompt")
    return {"chaibot_prompt": prompt, "buckets": buckets}


def _fallback(args, cve_ids: list[str], context: dict[str, dict]) -> dict:
    """Deterministic bucketing when no LLM is configured.

    Without the model we cannot read the chai-bot verdict reliably, so every CVE
    goes to `needs-review` (the safe, human-decision bucket) with a clear note.
    Coverage stays 100%.
    """
    log("[cve-analysis] building deterministic fallback triage (no LLM)")
    buckets = _empty_buckets()
    buckets["needs-review"] = list(cve_ids)

    bucket_lines = "\n".join(
        f"- {name}: {', '.join(ids) if ids else '(none)'}"
        for name, ids in buckets.items()
    )
    prompt = (
        f"[FALLBACK — LLM not configured. Set llm.enabled, llm.api_key and "
        f"llm.model in config.json for full skill-driven triage.]\n\n"
        f"cert-manager-operator {args.version or '<version>'} "
        f"(branch {args.branch or '<branch>'}, channel {args.channel or '<channel>'}, "
        f"tracker {args.jira_key or '<jira-key>'}).\n\n"
        f"Selected CVEs bucketed (needs manual review):\n{bucket_lines}\n\n"
        f"Next: configure the triage LLM, then re-run Analyze to categorize these "
        f"CVEs per the zstream-cve-triage skill and generate the PR-to-main prompt."
    )
    return {"chaibot_prompt": prompt, "buckets": buckets}


def main() -> int:
    args = base_parser("Analyze CVE comments and build the chai-bot prompt").parse_args()
    cve_ids = [c.strip() for c in args.cve_ids.split(",") if c.strip()]

    log(f"[cve-analysis] version={args.version or '-'} branch={args.branch or '-'}")
    if not cve_ids:
        log("[cve-analysis] ERROR: no CVEs selected. Pick CVEs first, then run.")
        return 2

    log(f"[cve-analysis] analyzing {len(cve_ids)} selected CVE(s)")
    context = _gather_chaibot_context(cve_ids, args.branch)
    for i, cve in enumerate(cve_ids, 1):
        has = "comments" in context.get(cve, {}) and bool(context[cve].get("comments"))
        log(f"[cve-analysis] ({i}/{len(cve_ids)}) {cve} "
            f"chai-bot analysis {'found' if has else 'not found'}")

    result = _run_with_llm(args, cve_ids, context) or _fallback(args, cve_ids, context)

    covered = sum(len(v) for v in result["buckets"].values())
    log(f"[cve-analysis] bucketed {covered}/{len(cve_ids)} CVEs into "
        f"{len([k for k, v in result['buckets'].items() if v])} active bucket(s)")

    artifact(
        chaibot_prompt=result["chaibot_prompt"],
        buckets=result["buckets"],
        cve_count=len(cve_ids),
    )
    log("[cve-analysis] done")
    return 0




if __name__ == "__main__":
    sys.exit(main())
