"""LLM client for the CVE triage step (zstream-cve-triage skill).

Loads the dedicated system prompt + skill from disk, builds the user message from
the selected CVEs and their chai-bot analysis, calls the configured
OpenAI-compatible chat API, and returns the model's raw text.

Config lives under ``llm`` in config.json (see src/core/config.py). The API key
is read from config (left empty in config.json.template) or the LLM_API_KEY env
var. When the LLM is not configured, ``is_configured()`` is False and callers
fall back to a deterministic local bucketing so the pipeline never breaks.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

from src.core.config import get_settings

logger = logging.getLogger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _resolve(path: str) -> Path:
    """Resolve a config path against the project root when it is relative."""
    p = Path(path)
    return p if p.is_absolute() else (_PROJECT_ROOT / p)


def get_api_key() -> str:
    """API key: config.json (llm.api_key) first, env var as fallback."""
    key = (get_settings().llm.api_key or "").strip()
    if key:
        return key
    for env in ("LLM_API_KEY", "ENMAAS_API_KEY"):
        value = os.environ.get(env, "").strip()
        if value:
            return value
    return ""


def is_configured() -> bool:
    """True when the triage LLM is enabled and has a key + model."""
    cfg = get_settings().llm
    return bool(cfg.enabled and get_api_key() and cfg.model)


def load_system_prompt() -> str:
    """Read the dedicated triage system prompt from the configured path."""
    path = _resolve(get_settings().llm.system_prompt_path)
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        logger.warning("Could not read system prompt at %s: %s", path, exc)
        return ""


def load_skill() -> str:
    """Read the zstream-cve-triage SKILL.md the LLM must follow."""
    path = _resolve(get_settings().llm.skill_path)
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        logger.warning("Could not read skill at %s: %s", path, exc)
        return ""


def build_system_message() -> str:
    """System message = the dedicated system prompt plus the skill it follows."""
    system_prompt = load_system_prompt()
    skill = load_skill()
    if skill:
        return f"{system_prompt}\n\n--- SKILL: zstream-cve-triage ---\n{skill}"
    return system_prompt


# Anthropic Messages API protocol version (EnMaaS exposes it at /v1/messages).
_ANTHROPIC_VERSION = "2023-06-01"


def complete(system_message: str, user_message: str) -> str:
    """Call the configured LLM and return the reply text.

    Two request formats, selected by llm.provider in config.json:

      * "anthropic" — the Anthropic Messages API (EnMaaS /v1/messages,
        x-api-key + anthropic-version headers). Claude answers directly,
        with no runaway hidden reasoning, so the triage output arrives
        within llm.max_tokens.
      * anything else — the OpenAI-compatible chat API (/chat/completions,
        Bearer auth, max_completion_tokens), e.g. for GLM models.

    Raises RuntimeError on any transport/API error so the caller can fall
    back.
    """
    cfg = get_settings().llm
    if cfg.model.startswith(("http://", "https://")):
        raise RuntimeError(
            f"llm.model is set to a URL ({cfg.model}) — it must be the model "
            "name (e.g. claude-sonnet-5-5). The endpoint URL belongs in "
            "llm.base_url."
        )
    if cfg.provider == "anthropic":
        return _complete_anthropic(system_message, user_message)
    return _complete_openai(system_message, user_message)


def _complete_anthropic(system_message: str, user_message: str) -> str:
    """Claude via the Anthropic Messages API (EnMaaS /v1/messages)."""
    import httpx  # local import: keeps module import cheap for the fallback path

    cfg = get_settings().llm
    url = cfg.base_url.rstrip("/") + "/messages"
    payload = {
        "model": cfg.model,
        "max_tokens": cfg.max_tokens,
        # NB: no temperature — Claude 5.x on EnMaaS rejects it
        # ("`temperature` is deprecated for this model"). llm.temperature
        # only applies to the OpenAI-compatible path.
        "system": system_message,
        "messages": [{"role": "user", "content": user_message}],
    }
    headers = {
        "x-api-key": get_api_key(),
        "anthropic-version": _ANTHROPIC_VERSION,
        "Content-Type": "application/json",
    }
    try:
        resp = httpx.post(url, json=payload, headers=headers, timeout=cfg.timeout_s)
        resp.raise_for_status()
        data = resp.json()
    except httpx.HTTPStatusError as exc:
        # Include the response body: a 404 usually means a wrong model name,
        # and the body says so.
        body = (exc.response.text or "")[:300]
        raise RuntimeError(
            f"LLM request failed: {exc} — {url} replied: {body}"
        ) from exc
    except Exception as exc:  # noqa: BLE001 - normalise all failures for the caller
        raise RuntimeError(f"LLM request failed: {exc}") from exc

    # The reply is a list of content blocks; keep the text ones.
    blocks = data.get("content") or []
    text = "\n".join(
        block.get("text", "")
        for block in blocks
        if isinstance(block, dict) and block.get("type") == "text"
    ).strip()
    if not text:
        stop = data.get("stop_reason") or "?"
        usage = data.get("usage") or {}
        raise RuntimeError(
            f"LLM returned no text (stop_reason={stop}, "
            f"output_tokens={usage.get('output_tokens')})"
        )
    if data.get("stop_reason") == "max_tokens":
        logger.warning("LLM reply hit llm.max_tokens and may be truncated")
    return text


def _complete_openai(system_message: str, user_message: str) -> str:
    """OpenAI-compatible chat API (EnMaaS /v1/chat/completions, GLM, ...)."""
    import httpx  # local import: keeps module import cheap for the fallback path

    cfg = get_settings().llm
    url = cfg.base_url.rstrip("/") + "/chat/completions"
    payload = {
        "model": cfg.model,
        "temperature": cfg.temperature,
        # EnMaaS (like newer OpenAI APIs) wants max_completion_tokens;
        # llm.max_tokens in config.json is the value sent here.
        "max_completion_tokens": cfg.max_tokens,
        "messages": [
            {"role": "system", "content": system_message},
            {"role": "user", "content": user_message},
        ],
    }
    headers = {
        "Authorization": f"Bearer {get_api_key()}",
        "Content-Type": "application/json",
    }
    try:
        resp = httpx.post(url, json=payload, headers=headers, timeout=cfg.timeout_s)
        resp.raise_for_status()
        data = resp.json()
    except httpx.HTTPStatusError as exc:
        body = (exc.response.text or "")[:300]
        raise RuntimeError(
            f"LLM request failed: {exc} — {url} replied: {body}"
        ) from exc
    except Exception as exc:  # noqa: BLE001 - normalise all failures for the caller
        raise RuntimeError(f"LLM request failed: {exc}") from exc

    choices = data.get("choices") or []
    message = (choices[0].get("message") or {}) if choices else {}
    content = message.get("content")
    if not (isinstance(content, str) and content.strip()):
        # Reasoning models (GLM) spend the completion budget on
        # reasoning_content first; when max_completion_tokens runs out
        # before the answer is written, content comes back null with
        # finish_reason "length" — surface that clearly instead of None.
        finish = choices[0].get("finish_reason") if choices else "?"
        usage = data.get("usage") or {}
        reasoning = (usage.get("completion_tokens_details") or {}).get(
            "reasoning_tokens"
        )
        hint = (
            " — the completion budget ran out (likely on reasoning); raise "
            "llm.max_tokens in config.json"
            if finish == "length"
            else ""
        )
        raise RuntimeError(
            f"LLM returned no content (finish_reason={finish}, "
            f"reasoning_tokens={reasoning}{hint})"
        )
    return content
