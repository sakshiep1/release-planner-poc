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

# Running script processes, keyed by (version, stage_key, sub_key) — the Stop
# button resolves the handle here and kills the whole process group.
_RUNNING: dict[tuple[str, str, str], asyncio.subprocess.Process] = {}
# Stages the user asked to stop; consumed by execute_stage to reset the stage
# to not_started instead of recording a failure.
_STOP_REQUESTED: set[tuple[str, str, str]] = set()


def _stage_key(version: str, stage_key: str, sub_key: str) -> tuple[str, str, str]:
    return (version or "", stage_key or "", sub_key or "")


def is_running(version: str, stage_key: str, sub_key: str = "") -> bool:
    return _stage_key(version, stage_key, sub_key) in _RUNNING


async def stop_script(version: str, stage_key: str, sub_key: str = "") -> bool:
    """Stop a running stage script. Returns False when it is not running.

    Scripts run in their own process group (start_new_session), so killing the
    group takes down the whole tree (bash -> make -> go test) — killing only
    the parent would orphan the children.
    """
    import signal

    key = _stage_key(version, stage_key, sub_key)
    proc = _RUNNING.get(key)
    if proc is None:
        return False
    _STOP_REQUESTED.add(key)

    def _kill(sig: int) -> None:
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            try:  # process may have died between the check and the signal
                proc.send_signal(sig)
            except (ProcessLookupError, PermissionError, OSError):
                pass

    _kill(signal.SIGTERM)
    try:
        await asyncio.wait_for(proc.wait(), timeout=5)
        return True
    except asyncio.TimeoutError:
        pass
    _kill(signal.SIGKILL)
    try:
        await asyncio.wait_for(proc.wait(), timeout=5)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except (ProcessLookupError, PermissionError, OSError):
            pass
    return True


def pop_stop_requested(version: str, stage_key: str, sub_key: str = "") -> bool:
    """Consume the stop-requested flag for a stage (True once)."""
    key = _stage_key(version, stage_key, sub_key)
    if key in _STOP_REQUESTED:
        _STOP_REQUESTED.discard(key)
        return True
    return False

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
    """Root of the automation workspace (holds releases/, schema/, scripts/art).

    Defaults to the in-repo automation/ folder; zstream.scripts_repo_path can
    point elsewhere (relative paths resolve from this project's root).
    """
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

    # ART scripts live in the automation workspace; dashboard-owned helpers
    # live in this project's scripts/.
    return [automation_root() / rel, _PROJECT_ROOT / rel]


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


def _build_env() -> dict[str, str]:
    """Base process env plus z-stream credentials."""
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
    # RELEASE_REPO drives the ART scripts' catalog lookups (verify,
    # test-upgrade-paths) — always exported when a checkout is configured so
    # per-stage --kubeconfig flags stay the only cluster-specific input.
    release_repo = (get_settings().zstream.repo_dirs or {}).get(
        "cert-manager-operator-release", ""
    )
    if release_repo:
        env["RELEASE_REPO"] = release_repo
    return env


async def run_script(
    script_key: str,
    args: list[str],
    stage_key: str,
    sub_key: str = "",
    version: str = "",
    on_line=None,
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
            lines.append(
                f"[INFO] Fix: set an absolute path in zstream.scripts.{script_key}."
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
    header = "$ " + " ".join(mask_secrets(c) for c in cmd)
    lines: list[str] = [header]
    artifacts: dict = {}
    await emit(header, "cmd")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(script_path.parent),
            env=_build_env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            start_new_session=True,  # own process group: Stop can kill the tree
        )
    except Exception as exc:  # noqa: BLE001 - surface any spawn failure to the UI
        msg = f"Failed to start script: {exc}"
        logger.error(msg)
        await emit(msg, "error")
        return {"exit_code": 126, "log": "\n".join(lines + [msg]) + "\n", "artifacts": {}}

    key = _stage_key(version, stage_key, sub_key)
    _RUNNING[key] = proc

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

    exit_code: int = 0
    timeout = cfg.script_timeouts.get(script_key, cfg.timeout_s)
    try:
        try:
            await asyncio.wait_for(_pump(), timeout=timeout)
            exit_code = await asyncio.wait_for(proc.wait(), timeout=30)
        except asyncio.TimeoutError:
            if key in _STOP_REQUESTED:
                # user-requested stop: the kill already happened in stop_script
                exit_code = await proc.wait()
            else:
                proc.kill()
                msg = f"Script timed out after {timeout}s"
                lines.append(msg)
                await emit(msg, "error")
                exit_code = 124
    finally:
        _RUNNING.pop(key, None)

    return {"exit_code": exit_code, "log": "\n".join(lines) + "\n", "artifacts": artifacts}
