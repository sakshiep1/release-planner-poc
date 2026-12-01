"""Jira issue creation for the z-stream release tracker (Stage 0).

Uses Jira REST API v3 (POST /rest/api/3/issue) with the same credential
resolution and basic-auth pattern as `jira_discovery.py`.
"""
from __future__ import annotations

import logging

import httpx

from src.services.jira_discovery import _get_jira_credentials

logger = logging.getLogger(__name__)


def _adf_doc(text: str) -> dict:
    """Wrap plain text in an Atlassian Document Format doc (required by v3)."""
    paragraphs = [
        {"type": "paragraph", "content": [{"type": "text", "text": line}]}
        for line in text.split("\n")
        if line.strip()
    ] or [{"type": "paragraph", "content": []}]
    return {"type": "doc", "version": 1, "content": paragraphs}


async def create_issue(
    project_key: str,
    issue_type: str,
    summary: str,
    description: str = "",
    labels: list[str] | None = None,
) -> dict:
    """Create a Jira issue and return {key, url}.

    Raises RuntimeError when credentials are missing or Jira rejects the call,
    so the caller can fall back to creating the run without a ticket.
    """
    jira_url, api_token, email = _get_jira_credentials()
    if not (jira_url and api_token and email):
        raise RuntimeError("Jira credentials are not configured in config.json")

    payload = {
        "fields": {
            "project": {"key": project_key},
            "issuetype": {"name": issue_type},
            "summary": summary,
            "description": _adf_doc(description or summary),
        }
    }
    if labels:
        payload["fields"]["labels"] = labels

    url = f"{jira_url.rstrip('/')}/rest/api/3/issue"
    async with httpx.AsyncClient() as client:
        resp = await client.post(url, json=payload, auth=(email, api_token), timeout=30.0)

    if resp.status_code not in (200, 201):
        logger.error("Jira issue creation failed (%d): %s", resp.status_code, resp.text[:300])
        raise RuntimeError(f"Jira returned {resp.status_code}: {resp.text[:200]}")

    data = resp.json()
    key = data.get("key", "")
    logger.info("Created Jira tracker %s in project %s", key, project_key)
    return {"key": key, "url": f"{jira_url.rstrip('/')}/browse/{key}"}
