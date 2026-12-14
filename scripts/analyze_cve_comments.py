#!/usr/bin/env python3
"""Analyze chai-bot CVE comments and emit the triage output (Step 2).

Reads the CVEs selected in the dashboard (--cve-ids), pulls every tracker's
latest chai-bot analysis comment (author ship-help-jira@redhat.com) from
Jira, then follows the `zstream-cve-triage` skill to:

  * categorize EVERY selected CVE/component pair into exactly one fix bucket,
    and
  * produce one PR-raising prompt per affected component (operator, jetstack,
    acmesolver, istio-csr, trust-manager).

The LLM is driven by a dedicated system prompt + the skill (config `llm.*`,
see src/core/config.py). The API key is left empty in config.json.template; fill
`llm.api_key` in config.json (or set LLM_API_KEY) and `llm.enabled: true`. When
the LLM is not configured, this script falls back to deterministic local
bucketing so the pipeline still completes.

The dashboard consumes the final artifact line:

    ::artifact:: {"chaibot_prompt": "...", "buckets": {...}, "component_prompts": {...}}
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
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

# The label the chai-bot applies to a Vulnerability ticket once it has posted
# its analysis comment (confirmed on real CM tickets, e.g. CM-1617, CM-1616).
# A ticket without this label has not been chai-bot analyzed yet, so there is
# nothing substantive to triage from.
AI_ANALYZED_LABEL = "ai-cve-analyzed"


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


# Buckets mirror release-state.schema.yaml's cveEntry.type taxonomy
# (direct_bump/replace_sustaining/go_stdlib/rpm/false_positive/deferred) plus
# a not-reachable split, so triage here stays consistent with compare-cves.sh
# and check-shipment-mr.sh.
BUCKET_KEYS = [
    "version-bump",
    "trivial-backport",
    "non-trivial-backport",
    "sustaining-tag-needed",
    "go-stdlib-rebuild",
    "not-reachable",
    "not-affected",
    "no-chai-bot-analysis",
    "needs-secondary-review",
]

# Older triage outputs (and the LLM, if it follows an older prompt) used the
# single "needs-review" bucket; accept it as an alias so stored/legacy
# artifacts still normalize cleanly.
_BUCKET_ALIASES: dict[str, str] = {
    "needs-review": "needs-secondary-review",
}

# release-state.schema.yaml cveEntry.components enum — the canonical component
# set every per-component PR prompt is grouped by.
COMPONENT_KEYS = ["operator", "jetstack", "acmesolver", "istio-csr", "trust-manager"]

# Substring match order matters: check more specific names ("acmesolver",
# "istio-csr", "trust-manager") before the generic names they could otherwise
# be mistaken for ("jetstack", "operator").
_COMPONENT_SUBSTRINGS: tuple[tuple[str, str], ...] = (
    ("acmesolver", "acmesolver"),
    ("istio-csr", "istio-csr"),
    ("trust-manager", "trust-manager"),
    ("jetstack", "jetstack"),
    ("bundle", "operator"),
    ("operator", "operator"),
)


def _empty_buckets() -> dict[str, list[str]]:
    return {k: [] for k in BUCKET_KEYS}


def _map_component(affected_image: str | None, labels: list[str] | None = None) -> str:
    """Map a ticket's affected image (or pscomponent label) to the canonical
    component set (release-state.schema.yaml cveEntry.components).

    Real Jira data: affected_image is customfield_10669, e.g.
    "cert-manager/cert-manager-operator-bundle" or
    "cert-manager/jetstack-cert-manager-acmesolver-rhel9". Falls back to a
    ticket's `pscomponent:<image>` label when affected_image is blank — both
    are populated on real tickets. Returns "unmapped" (never silently
    dropped) when neither signal identifies a known component.
    """
    candidates = [affected_image or ""]
    for label in labels or []:
        if label.startswith("pscomponent:"):
            candidates.append(label[len("pscomponent:"):])
    for text in candidates:
        lowered = text.lower()
        if not lowered:
            continue
        for substr, component in _COMPONENT_SUBSTRINGS:
            if substr in lowered:
                return component
    return "unmapped"


def _has_ai_analysis(labels: list[str] | None) -> bool:
    """True when the ticket carries the chai-bot's ai-cve-analyzed label."""
    return any(
        (lbl or "").strip().lower() == AI_ANALYZED_LABEL for lbl in (labels or [])
    )


def _pair_ids(cve_ids: list[str], context: dict[str, list[dict]]) -> list[str]:
    """Canonical (cve, component) pair ids for bucket coverage.

    '<cve>' when no Jira Vulnerability ticket was found at all for that CVE;
    '<cve>:<component>' per distinct component otherwise, since the same CVE
    commonly has one ticket per affected component (confirmed on real data:
    CVE-2026-78661 has 4 CM tickets — operator, jetstack, trust-manager,
    istio-csr — each with its own status/analysis). Two tickets that map to
    the same component (e.g. a duplicate Jira tracker) collapse to one pair.
    """
    pairs: list[str] = []
    seen: set[str] = set()
    for cve in cve_ids:
        tickets = context.get(cve) or []
        if not tickets:
            if cve not in seen:
                seen.add(cve)
                pairs.append(cve)
        else:
            for ctx in tickets:
                pair = f"{cve}:{ctx.get('component', 'unmapped')}"
                if pair not in seen:
                    seen.add(pair)
                    pairs.append(pair)
    return pairs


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


def _gather_chaibot_context(cve_ids: list[str], branch: str) -> dict[str, list[dict]]:
    """Best-effort: pull every Jira Vulnerability ticket + chai-bot comment per CVE.

    Returns {cve_id: [ticket_ctx, ...]} — ONE ENTRY PER TICKET, because the
    same CVE is commonly tracked by a separate Jira ticket per affected
    component. Each ticket_ctx: {jira_key, component, ai_cve_analyzed,
    severity, cvss_score, status, affected_image, upstream_component,
    comments}. Network/credential failures degrade to an empty list per CVE
    so the script still runs offline.
    """
    context: dict[str, list[dict]] = {c: [] for c in cve_ids}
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
        context[ticket.cve_id].append({
            "jira_key": ticket.jira_key,
            "component": _map_component(ticket.affected_image, ticket.labels),
            "ai_cve_analyzed": _has_ai_analysis(ticket.labels),
            "severity": ticket.severity,
            "cvss_score": ticket.cvss_score,
            "status": ticket.status,
            "affected_image": ticket.affected_image,
            "upstream_component": ticket.upstream_component,
            "comments": analysis or "",
        })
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


# ─── openshift-sustaining / ocp-build-data advisory lookups ─────────────────
#
# Best-effort, read-only GitHub lookups mirroring the mechanisms
# automation/scripts/art/compare-cves.sh and check-ocp-build-data.sh already
# use post-build — ported here as a lighter, advisory pre-build check (no
# ancestor-chain verification, no strict release-cache files). Network or
# API failures degrade to "checked": False so the triage pipeline never
# breaks offline; those scripts remain the authoritative final gate.

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
_GO_VERSION_RE = re.compile(r"\bgo ?1\.(\d+)(?:\.(\d+))?\b", re.IGNORECASE)

_sustaining_releases_cache: dict[str, list | None] = {}
_go_stream_cache: dict[tuple[str, str], dict] = {}


def _github_json(url: str) -> object | None:
    """GET a GitHub API URL and parse JSON; None on any failure (network,
    404, rate limit) — this is an advisory lookup, never fatal."""
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.load(resp)
    except Exception as exc:  # noqa: BLE001 - network/API failures are non-fatal
        log(f"[cve-analysis] GitHub lookup failed for {url}: {exc}")
        return None


def _fetch_github_text(repo: str, branch: str, path: str) -> str:
    """File text from the GitHub contents API, '' on any failure."""
    import base64

    url = f"https://api.github.com/repos/{repo}/contents/{path}?ref={branch}"
    data = _github_json(url)
    if not isinstance(data, dict):
        return ""
    try:
        return base64.b64decode(data.get("content", "")).decode(errors="replace")
    except Exception:  # noqa: BLE001
        return ""


# Split on ';', ',' and newlines — built via chr(10) so the pattern source
# carries no escape sequences.
_MODULE_SPLIT_RE = re.compile("[;," + chr(10) + "]")


def _split_modules(upstream_component: str) -> list[str]:
    """The raw Jira upstream_component field is free-form and can name several
    modules separated by ';', ',' or newlines (e.g.
    'golang.org/x/net/dnsmessage; golang.org/x/crypto'). Split it into clean,
    order-preserved, de-duplicated module paths; [] when nothing usable."""
    out: list[str] = []
    seen: set[str] = set()
    for part in _MODULE_SPLIT_RE.split(upstream_component or ""):
        mod = part.strip().strip('"').strip("'").rstrip("/")
        if mod and mod not in seen:
            seen.add(mod)
            out.append(mod)
    return out


def _sustaining_repo_name(module_path: str) -> str:
    """One Go module path -> openshift-sustaining repo name; '' when the path
    has no identifiable repo.

    openshift-sustaining repos are named after the module ROOT, not the
    vulnerable package ('golang.org/x/crypto/ssh' -> 'crypto'). A path whose
    first segment has no '.' is a Go stdlib package path ('net/http',
    'crypto/tls') - stdlib CVEs are fixed by a Go rebuild, never a sustaining
    go.mod replace, so those are never looked up here ('').
    """
    text = (module_path or "").strip().rstrip("/")
    if not text:
        return ""
    segments = text.split("/")
    first = segments[0]
    if "." not in first:
        # No host/domain -> stdlib package path (net/http, crypto/tls).
        return ""
    if len(segments) >= 3 and first == "golang.org" and segments[1] == "x":
        # golang.org/x/<root>[/pkg...][/vN] -> <root>; handles plain
        # 'golang.org/x/net' (unchanged), package paths
        # ('golang.org/x/crypto/ssh' -> 'crypto') and major-version suffixes
        # ('golang.org/x/net/v2' -> 'net').
        return segments[2]
    if len(segments) >= 3:
        # Other hosted modules (github.com/<org>/<repo>/...): best-effort -
        # openshift-sustaining naming for non-golang.org/x modules is not
        # guaranteed ('github.com/golang-jwt/jwt/v4' -> 'jwt', not 'v4').
        return segments[2]
    # Fallback: the last segment (previous behavior for bare module paths).
    return segments[-1]


def _fetch_sustaining_releases(repo: str) -> list | None:
    if repo in _sustaining_releases_cache:
        return _sustaining_releases_cache[repo]
    data = _github_json(
        f"https://api.github.com/repos/openshift-sustaining/{repo}/releases?per_page=100"
    )
    result = data if isinstance(data, list) else None
    _sustaining_releases_cache[repo] = result
    return result


def _check_sustaining_tag(upstream_component: str, cve_id: str) -> dict:
    """Best-effort: does an openshift-sustaining/<repo> release already name
    this CVE? {"checked": bool, "present": bool, "tag": str, "repo": str}.

    Advisory only — not the strict ancestor-chain audit compare-cves.sh runs
    post-build; a 'not present' result here does not prove a tag is missing,
    only that this lookup could not confirm one.
    """
    repo = _sustaining_repo_name(upstream_component)
    out = {"checked": False, "present": False, "tag": "", "repo": repo}
    if not repo:
        return out
    releases = _fetch_sustaining_releases(repo)
    if releases is None:
        return out
    out["checked"] = True
    for release in releases:
        if not isinstance(release, dict):
            continue
        text = f"{release.get('name') or ''}\n{release.get('body') or ''}"
        if cve_id in _CVE_RE.findall(text):
            out["present"] = True
            out["tag"] = str(release.get("tag_name") or "")
            break
    return out


def _check_go_stream(branch: str, fixed_go_version: str) -> dict:
    """Best-effort: does ocp-build-data's streams.yml already carry a Go
    stream covering `fixed_go_version` on this branch's cert-manager-X.Y
    ocp-build-data group? Mirrors check-ocp-build-data.sh's
    "streams.yml rhel-9-golang image contains v<go_version>" check.
    {"checked": bool, "covered": bool, "image": str}.
    """
    minor = re.sub(r"^cert-manager-", "", branch or "")
    cache_key = (minor, fixed_go_version)
    if cache_key in _go_stream_cache:
        return _go_stream_cache[cache_key]
    out = {"checked": False, "covered": False, "image": ""}
    if minor and fixed_go_version:
        text = _fetch_github_text(
            "openshift-eng/ocp-build-data", f"cert-manager-{minor}", "streams.yml"
        )
        if text:
            try:
                import yaml

                streams = yaml.safe_load(text) or {}
                image = str((streams.get("rhel-9-golang") or {}).get("image") or "")
                out = {
                    "checked": True,
                    "covered": f"v{fixed_go_version}" in image,
                    "image": image,
                }
            except Exception:  # noqa: BLE001
                pass
    _go_stream_cache[cache_key] = out
    return out


def _extract_fixed_go_version(comment_text: str) -> str:
    """Best-effort: the Go version the chai-bot analysis says fixes a stdlib
    CVE ('fixed in go1.25.4' / 'go 1.25' -> '1.25.4' / '1.25'). '' if none
    found. The chai-bot text is the only source for this — no external Go
    vulnerability database is queried.
    """
    m = _GO_VERSION_RE.search(comment_text or "")
    if not m:
        return ""
    minor, patch = m.group(1), m.group(2)
    return f"1.{minor}.{patch}" if patch else f"1.{minor}"


def _build_user_message(args, cve_ids: list[str], context: dict[str, list[dict]]) -> str:
    """Assemble the user turn: release metadata + per-(CVE, component)
    chai-bot analysis, plus the pre-computed sustaining/go-stream facts so
    the LLM reasons over given facts instead of inventing GitHub lookups.
    """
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
        tickets = context.get(cve) or []
        if not tickets:
            lines.append(f"- {cve}")
            lines.append("  (no Jira Vulnerability ticket found for this CVE)")
            continue
        for ctx in tickets:
            header = f"- {cve} ({ctx['jira_key']}) component={ctx.get('component', 'unmapped')}"
            if ctx.get("severity"):
                header += f" severity={ctx['severity']}"
            if ctx.get("cvss_score") is not None:
                header += f" cvss={ctx['cvss_score']}"
            if ctx.get("upstream_component"):
                header += f" module={ctx['upstream_component']}"
            lines.append(header)

            if not ctx.get("ai_cve_analyzed"):
                lines.append(
                    "  ⚠ no ai-cve-analyzed label on this ticket — chai-bot "
                    "analysis required before this can be triaged with confidence."
                )

            comments = ctx.get("comments")
            if comments:
                lines.append("  chai-bot analysis:")
                for cl in comments.splitlines():
                    lines.append(f"    {cl}")
            else:
                lines.append("  chai-bot analysis: (none available)")

            # Pre-computed go-stdlib fact: only when the chai-bot text names a
            # fixed Go version at all.
            fixed_go = _extract_fixed_go_version(comments or "")
            if fixed_go:
                go_stream = _check_go_stream(args.branch, fixed_go)
                if go_stream["checked"]:
                    status = (
                        f"already covers it (image={go_stream['image']})"
                        if go_stream["covered"]
                        else "does NOT yet cover it"
                    )
                    lines.append(
                        f"  go-stdlib fact: chai-bot names fixed Go version {fixed_go}; "
                        f"ocp-build-data streams.yml {status}."
                    )
                else:
                    lines.append(
                        f"  go-stdlib fact: chai-bot names fixed Go version {fixed_go}; "
                        "could not check ocp-build-data streams.yml (network/offline)."
                    )

            # Pre-computed sustaining-tag facts: one per Go module the ticket
            # names (the raw field can carry several, ';'/','/newline
            # separated). Stdlib package paths ('net/http') and unrecognized
            # paths yield no repo and are silently skipped; the operator's own
            # direct components (cert-manager, jetstack-cert-manager,
            # istio-csr) never need a sustaining tag.
            upstream = ctx.get("upstream_component") or ""
            for module in _split_modules(upstream):
                sustaining = _check_sustaining_tag(module, cve)
                if not sustaining["repo"]:
                    continue  # stdlib / unrecognized - no lookahead possible
                if sustaining["checked"]:
                    status = (
                        f"already has a release naming this CVE (tag={sustaining['tag']})"
                        if sustaining["present"]
                        else "has no release naming this CVE yet"
                    )
                    lines.append(
                        f"  sustaining-tag fact: openshift-sustaining/{sustaining['repo']} "
                        f"(module {module}) {status}."
                    )
                else:
                    lines.append(
                        f"  sustaining-tag fact: openshift-sustaining/{sustaining['repo']} "
                        f"(module {module}) could not be checked "
                        "(network/offline)."
                    )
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


def _normalize_buckets(raw: dict, pair_ids: list[str]) -> dict[str, list[str]]:
    """Force the LLM buckets onto all 8 keys with 100% coverage over the
    (cve, component) pair set, no duplicates."""
    buckets = _empty_buckets()
    seen: set[str] = set()
    for key in BUCKET_KEYS:
        # canonical key plus any legacy alias (e.g. "needs-review")
        raw_lists = [raw.get(key, []) or []]
        for alias, canonical in _BUCKET_ALIASES.items():
            if canonical == key:
                raw_lists.append(raw.get(alias, []) or [])
        for raw_list in raw_lists:
            for pid in raw_list:
                if pid in pair_ids and pid not in seen:
                    buckets[key].append(pid)
                    seen.add(pid)
    # Any pair the model forgot lands in needs-secondary-review so nothing
    # is dropped.
    for pid in pair_ids:
        if pid not in seen:
            buckets["needs-secondary-review"].append(pid)
    return buckets


def _run_with_llm(args, cve_ids: list[str], context: dict[str, list[dict]]) -> dict | None:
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

    pair_ids = _pair_ids(cve_ids, context)
    buckets = _normalize_buckets(parsed.get("buckets", {}), pair_ids)
    component_prompts = parsed.get("component_prompts")
    if not isinstance(component_prompts, dict):
        component_prompts = {}
    prompt = parsed.get("chaibot_prompt") or reply.strip()
    log("[cve-analysis] triage LLM returned buckets + chai-bot prompt")
    return {
        "chaibot_prompt": prompt,
        "buckets": buckets,
        "component_prompts": component_prompts,
    }


_NOT_AFFECTED_KEYWORDS = ("not affected", "false positive", "not vulnerable", "no risk")


def _enforce_no_analysis_bucket(
    buckets: dict[str, list[str]], cve_ids: list[str], context: dict[str, list[dict]]
) -> dict[str, list[str]]:
    """Move every (cve, component) pair whose tickets carry NO
    `ai-cve-analyzed` label into the dedicated `no-chai-bot-analysis` bucket.

    Applied after BOTH the LLM and the fallback path, so the split is
    deterministic regardless of what the model did with those pairs: a ticket
    the chai-bot has not analyzed yet can never be meaningfully triaged, and
    must be visibly separated from genuinely-inconclusive analyses (which
    stay in `needs-secondary-review`). Pairs with no Jira ticket at all are
    left where they are (needs-secondary-review) — there is no ticket to
    re-run chai-bot on.
    """
    for cve in cve_ids:
        tickets = context.get(cve) or []
        if not tickets:
            continue
        by_component: dict[str, list[dict]] = {}
        for ctx in tickets:
            by_component.setdefault(ctx.get("component", "unmapped"), []).append(ctx)
        for component, ctxs in by_component.items():
            if any(c.get("ai_cve_analyzed") for c in ctxs):
                continue  # at least one ticket was analyzed — triage it normally
            pid = f"{cve}:{component}"
            for ids in buckets.values():
                if pid in ids:
                    ids.remove(pid)
            if pid not in buckets["no-chai-bot-analysis"]:
                buckets["no-chai-bot-analysis"].append(pid)
    return buckets


def _fallback(args, cve_ids: list[str], context: dict[str, list[dict]]) -> dict:
    """Deterministic bucketing when no LLM is configured.

    Unlike dumping every CVE into needs-review unconditionally, this applies
    the two signals that don't need an LLM: the ai-cve-analyzed label (a
    ticket without it gets an explicit "chai-bot analysis required" reason
    instead of a generic one) and an obvious not-affected / false-positive
    keyword already present in the chai-bot comment text. Everything else
    still lands in needs-secondary-review — without an LLM we cannot reliably read a
    nuanced sustaining/stdlib/backport verdict — but the reason is explicit.
    Coverage stays 100% over every (cve, component) pair.
    """
    log("[cve-analysis] building deterministic fallback triage (no LLM)")
    buckets = _empty_buckets()
    reasons: dict[str, str] = {}

    for cve in cve_ids:
        tickets = context.get(cve) or []
        if not tickets:
            buckets["needs-secondary-review"].append(cve)
            reasons[cve] = "no Jira Vulnerability ticket found for this CVE"
            continue
        # Two tickets can map to the same component (e.g. a duplicate Jira
        # tracker) — group by component first so each (cve, component) pair
        # is decided once from the combined signal, not emitted twice.
        by_component: dict[str, list[dict]] = {}
        for ctx in tickets:
            by_component.setdefault(ctx.get("component", "unmapped"), []).append(ctx)
        for component, ctxs in by_component.items():
            pid = f"{cve}:{component}"
            analyzed = [c for c in ctxs if c.get("ai_cve_analyzed")]
            if not analyzed:
                buckets["no-chai-bot-analysis"].append(pid)
                reasons[pid] = "no ai-cve-analyzed label — chai-bot analysis required"
                continue
            comments_lower = " ".join(c.get("comments") or "" for c in analyzed).lower()
            if any(kw in comments_lower for kw in _NOT_AFFECTED_KEYWORDS):
                buckets["not-affected"].append(pid)
                reasons[pid] = "chai-bot analysis indicates not affected / false positive"
            else:
                buckets["needs-secondary-review"].append(pid)
                reasons[pid] = (
                    "no LLM configured — cannot triage the chai-bot analysis "
                    "automatically"
                )

    bucket_lines = "\n".join(
        f"- {name}: {', '.join(ids) if ids else '(none)'}"
        for name, ids in buckets.items()
    )
    reason_lines = "\n".join(f"- {pid}: {reason}" for pid, reason in reasons.items())
    prompt = (
        f"[FALLBACK — LLM not configured. Set llm.enabled, llm.api_key and "
        f"llm.model in config.json for full skill-driven triage.]\n\n"
        f"cert-manager-operator {args.version or '<version>'} "
        f"(branch {args.branch or '<branch>'}, channel {args.channel or '<channel>'}, "
        f"tracker {args.jira_key or '<jira-key>'}).\n\n"
        f"Selected CVEs bucketed (needs manual review):\n{bucket_lines}\n\n"
        f"Reasons:\n{reason_lines}\n\n"
        f"Next: configure the triage LLM, then re-run Analyze to categorize these "
        f"CVEs per the zstream-cve-triage skill and generate the per-component "
        f"PR-to-main prompts."
    )
    return {"chaibot_prompt": prompt, "buckets": buckets, "component_prompts": {}}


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
        tickets = context.get(cve) or []
        if not tickets:
            log(f"[cve-analysis] ({i}/{len(cve_ids)}) {cve} no Jira ticket found")
            continue
        for ctx in tickets:
            has = bool(ctx.get("comments"))
            flag = "" if ctx.get("ai_cve_analyzed") else " [NO ai-cve-analyzed LABEL]"
            log(
                f"[cve-analysis] ({i}/{len(cve_ids)}) {cve} [{ctx.get('jira_key')}] "
                f"component={ctx.get('component')} "
                f"chai-bot analysis {'found' if has else 'not found'}{flag}"
            )

    result = _run_with_llm(args, cve_ids, context) or _fallback(args, cve_ids, context)
    result["buckets"] = _enforce_no_analysis_bucket(
        result["buckets"], cve_ids, context
    )

    pair_ids = _pair_ids(cve_ids, context)
    covered = sum(len(v) for v in result["buckets"].values())
    log(
        f"[cve-analysis] bucketed {covered}/{len(pair_ids)} CVE/component pair(s) into "
        f"{len([k for k, v in result['buckets'].items() if v])} active bucket(s)"
    )

    artifact(
        chaibot_prompt=result["chaibot_prompt"],
        buckets=result["buckets"],
        component_prompts=result.get("component_prompts", {}),
        cve_count=len(cve_ids),
    )
    log("[cve-analysis] done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
