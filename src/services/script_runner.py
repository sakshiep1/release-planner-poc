"""Run external z-stream automation scripts as subprocesses.

Streams stdout/stderr line-by-line to SSE (`zstream_log`) while persisting the
captured log to the stage row. Scripts may emit structured artifacts with:

    ::artifact:: {"pr_url": "https://github.com/..."}

Credential values are masked before anything is logged or stored.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from pathlib import Path

from src.core.config import get_settings
from src.core.sse import sse_broker

logger = logging.getLogger(__name__)

ARTIFACT_PREFIX = "::artifact::"
_PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Shell scripts colourise their output; strip the escapes so the UI can
# render its own styling from the [LEVEL] tag instead.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_LEVEL_RE = re.compile(r"^\[(INFO|SUCCESS|WARNING|ERROR|DRY RUN)\]")


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def line_level(line: str) -> str:
    """Map a script log line to a UI level."""
    match = _LEVEL_RE.match(line.strip())
    if match:
        return match.group(1).lower().replace(" ", "_")
    if "[DRY RUN]" in line:
        return "dry_run"
    return "info"


def automation_root() -> Path:
    """Root of the z-stream-automation workspace (holds releases/, scripts/)."""
    cfg = get_settings().zstream
    base = Path(cfg.scripts_repo_path) if cfg.scripts_repo_path else _PROJECT_ROOT
    if not base.is_absolute():
        base = (_PROJECT_ROOT / base).resolve()
    return base


def script_search_paths(script_key: str) -> list[Path]:
    """Every location checked when resolving a script (for diagnostics)."""
    cfg = get_settings().zstream
    rel = cfg.scripts.get(script_key, "")
    if not rel:
        return []

    candidate = Path(rel)
    if candidate.is_absolute():
        return [candidate]

    # ART scripts live in the automation workspace, dashboard-owned helpers in
    # this project's scripts/, and rebase_automation.sh (PR #445) ships inside
    # the cert-manager-operator checkout.
    bases = [automation_root(), _PROJECT_ROOT]
    operator_repo = cfg.repo_dirs.get("cert-manager-operator")
    if operator_repo:
        bases.append(Path(operator_repo).expanduser())
    return [base / rel for base in bases]


def resolve_script_path(script_key: str) -> Path | None:
    """Resolve a registry key to an absolute script path, if it exists."""
    for path in script_search_paths(script_key):
        if path.exists():
            return path
    return None


def script_available(script_key: str) -> bool:
    return resolve_script_path(script_key) is not None


def _secret_values() -> list[str]:
    creds = get_settings().zstream.credentials
    return [v for v in creds.model_dump().values() if isinstance(v, str) and len(v) > 4]


def mask_secrets(text: str) -> str:
    for secret in _secret_values():
        text = text.replace(secret, "***")
    return text


def _build_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Base process env plus z-stream credentials and per-stage variables."""
    creds = get_settings().zstream.credentials
    env = os.environ.copy()
    mapping = {
        "GITHUB_TOKEN": creds.github_token,
        "GITLAB_TOKEN": creds.gitlab_token,
        "REGISTRY_USER": creds.registry_user,
        "REGISTRY_TOKEN": creds.registry_token,
        "KUBECONFIG": creds.kubeconfig,
    }
    for key, value in mapping.items():
        if value:
            env[key] = value
    for key, value in (extra or {}).items():
        if value:
            env[key] = value
    return env


async def run_script(
    script_key: str,
    args: list[str],
    stage_key: str,
    sub_key: str = "",
    version: str = "",
    on_line=None,
    env_extra: dict[str, str] | None = None,
    cwd: str | None = None,
) -> dict:
    """Execute a registered script.

    Returns {exit_code, log, artifacts}. Never raises for script failure —
    a non-zero exit code is reported in the result instead.
    """
    cfg = get_settings().zstream
    script_path = resolve_script_path(script_key)
    channel = f"zstream:{version}" if version else None

    async def emit(line: str, level: str = "info") -> None:
        await sse_broker.publish(
            "zstream_log",
            {
                "version": version,
                "stage_key": stage_key,
                "sub_key": sub_key,
                "line": line,
                "level": level,
            },
            channel=channel,
        )

    if script_path is None:
        rel = cfg.scripts.get(script_key, "")
        lines = [f"[ERROR] Script '{script_key}' was not found."]
        if not rel:
            lines.append(
                f"[INFO] zstream.scripts.{script_key} is not set in config.json."
            )
        else:
            lines.append(f"[INFO] Configured path: {rel}")
            lines.append("[INFO] Searched:")
            lines += [f"[INFO]   {p}" for p in script_search_paths(script_key)]
            if not cfg.repo_dirs.get("cert-manager-operator"):
                lines.append(
                    "[INFO] zstream.repo_dirs.cert-manager-operator is empty, "
                    "so the operator checkout was not searched."
                )
            lines.append(
                "[INFO] Fix: set an absolute path in zstream.scripts."
                f"{script_key}, or point zstream.repo_dirs.cert-manager-operator "
                "at a checkout that contains it."
            )
        msg = "\n".join(lines)
        logger.warning("Script %s not found (configured: %s)", script_key, rel)
        for line in lines:
            await emit(line, line_level(line))
        return {"exit_code": 127, "log": msg + "\n", "artifacts": {}}

    # Shell scripts run directly; .py scripts go through the configured python.
    if script_path.suffix == ".sh":
        cmd = ["bash", str(script_path), *args]
    else:
        cmd = [cfg.python_bin, str(script_path), *args]
    env_prefix = " ".join(f"{k}={v}" for k, v in sorted((env_extra or {}).items()) if v)
    header = f"$ {env_prefix + ' ' if env_prefix else ''}" + " ".join(
        mask_secrets(c) for c in cmd
    )
    lines: list[str] = [header]
    artifacts: dict = {}
    await emit(header, "cmd")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=cwd or str(script_path.parent),
            env=_build_env(env_extra),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
    except Exception as exc:  # noqa: BLE001 - surface any spawn failure to the UI
        msg = f"Failed to start script: {exc}"
        logger.error(msg)
        await emit(msg, "error")
        return {"exit_code": 126, "log": "\n".join(lines + [msg]) + "\n", "artifacts": {}}

    async def _pump() -> None:
        assert proc.stdout is not None
        while True:
            raw = await proc.stdout.readline()
            if not raw:
                break
            line = strip_ansi(mask_secrets(raw.decode(errors="replace").rstrip("\n")))
            if line.startswith(ARTIFACT_PREFIX):
                payload = line[len(ARTIFACT_PREFIX):].strip()
                try:
                    parsed = json.loads(payload)
                    if isinstance(parsed, dict):
                        artifacts.update(parsed)
                except json.JSONDecodeError:
                    logger.debug("Bad ::artifact:: payload: %s", payload[:120])
                continue
            lines.append(line)
            if on_line:
                on_line(line)
            await emit(line, line_level(line))

    try:
        await asyncio.wait_for(_pump(), timeout=cfg.timeout_s)
        exit_code = await asyncio.wait_for(proc.wait(), timeout=30)
    except asyncio.TimeoutError:
        proc.kill()
        msg = f"Script timed out after {cfg.timeout_s}s"
        lines.append(msg)
        await emit(msg, "error")
        exit_code = 124

    return {"exit_code": exit_code, "log": "\n".join(lines) + "\n", "artifacts": artifacts}
