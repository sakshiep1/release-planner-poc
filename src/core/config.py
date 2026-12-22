from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config.json"


class ServerConfig(BaseModel):
    host: str = "0.0.0.0"
    port: int = 8000
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:5173"])
    log_level: str = "info"


class DatabaseConfig(BaseModel):
    url: str = "sqlite+aiosqlite:///data/dashboard.db"
    echo: bool = False


class SSEConfig(BaseModel):
    retry_ms: int = 3000
    heartbeat_interval_s: int = 15
    max_connections: int = 50


class ScannerConfig(BaseModel):
    repo_path: str = ""
    govulncheck_timeout_s: int = 300
    parallel_scans: int = 1
    cursor_api_key: str = ""
    cursor_model: str = "composer-2.5"


class JiraCredentialsConfig(BaseModel):
    """Jira REST API credentials and settings (env vars override these if set)."""
    url: str = ""
    email: str = ""
    api_token: str = ""
    # Jira account whose comments carry the chai-bot CVE analysis. The CVE
    # triage (scripts/analyze_cve_comments.py) reads the latest analysis
    # comment from this author on each Vulnerability tracker.
    chaibot_author: str = "ship-help-jira@redhat.com"
    # Jira project that holds the Vulnerability trackers read by the CVE
    # triage. Empty = search every project the credentials can see.
    project_key: str = "CM"


class ZStreamCredentials(BaseModel):
    """Credentials injected as env vars into z-stream automation scripts."""
    github_token: str = ""
    gitlab_token: str = ""
    registry_user: str = ""
    registry_token: str = ""
    kubeconfig: str = ""


class ZStreamJiraTracker(BaseModel):
    """Defaults for the Stage 0 release tracker ticket."""
    project_key: str = "CM"
    issue_type: str = "Task"
    summary_template: str = "Z-Stream release cert-manager-operator v{version}"
    description_template: str = (
        "Z-stream release tracker for cert-manager-operator v{version} "
        "(branch {branch}, channel {channel})."
    )


class ZStreamConfig(BaseModel):
    """Z-stream automation: external script registry and runtime settings."""
    # Automation workspace (releases/, schema/, scripts/art). Relative paths are
    # resolved from this project's root; it ships in-repo under automation/.
    scripts_repo_path: str = "automation"
    python_bin: str = "python3"
    timeout_s: int = 3600
    # Per-script timeout overrides (seconds), keyed by script registry key.
    # Cluster stages (upgrade paths, e2e) legitimately run 30-60+ min with
    # quiet stretches, so they get more than the global timeout_s — a kill at
    # 3600s would look like a hang in the UI.
    script_timeouts: dict[str, int] = Field(
        default_factory=lambda: {"upgrade_path": 7200, "e2e": 7200}
    )
    # Safe mode appends each script's dry-run/no-push flag so nothing is
    # pushed, no PR is opened, and no MR is touched. Turn off for a real run.
    safe_mode: bool = True
    # Local clones passed to the ART scripts (--repo-dir / --obd-dir / RELEASE_REPO)
    repo_dirs: dict[str, str] = Field(default_factory=dict)
    # Upstream/downstream repo pairs inspected by the rebase check.
    rebase_repos: dict[str, dict[str, str]] = Field(default_factory=dict)
    # Components that get a "Raise rebase PR" button (operand fork rebase via
    # scripts/art/rebase-operand.sh). istio-csr is normally handled with
    # dependency-bump PRs, so only jetstack (the jetstack-cert-manager fork)
    # by default. Named "jetstack" — not "cert-manager" — to match the
    # versions.jetstack-cert-manager key in the release-state schema and
    # avoid confusion with cert-manager-operator / cert-manager-istio-csr /
    # cert-manager-trust-manager, which all also have "cert-manager" in them.
    rebase_pr_components: list[str] = Field(default_factory=lambda: ["jetstack"])
    # Git remote in each local fork clone that the rebase branch is pushed to.
    fork_remote: str = "fork"
    # Go major.minor per release branch, written to release-state.yaml
    # (go_version / go_builder). Unlisted branches get TODO.
    go_versions: dict[str, str] = Field(default_factory=dict)
    scripts: dict[str, str] = Field(default_factory=dict)
    credentials: ZStreamCredentials = Field(default_factory=ZStreamCredentials)
    jira_tracker: ZStreamJiraTracker = Field(default_factory=ZStreamJiraTracker)


class LLMConfig(BaseModel):
    """LLM used by the CVE triage step (zstream-cve-triage skill).

    Defaults to Claude via EnMaaS' Anthropic Messages API
    (https://api.enmaas.devshift.net/v1/messages, x-api-key +
    anthropic-version headers, llm.max_tokens). Claude answers directly —
    no runaway hidden reasoning — so the triage output arrives within the
    budget. Set llm.provider to "openai" (or anything else) to use the
    OpenAI-compatible /chat/completions format instead, e.g. for GLM.

    `api_key` is intentionally left empty in config.json.template; fill it
    in the git-ignored config.json (or set LLM_API_KEY / ENMAAS_API_KEY).
    When the key is empty or `enabled` is false, the triage script falls
    back to a deterministic local bucketing instead of calling the LLM, so
    the pipeline never breaks.
    """

    enabled: bool = False
    provider: str = "anthropic"  # "anthropic" | anything else = OpenAI-compatible
    api_key: str = ""
    base_url: str = "https://api.enmaas.devshift.net/v1"
    model: str = "claude-sonnet-5-5"
    # Dedicated system prompt + skill the triage LLM is invoked with. Relative
    # paths resolve from the project root.
    system_prompt_path: str = "automation/skills/zstream-cve-triage/system-prompt.md"
    skill_path: str = "automation/skills/zstream-cve-triage/SKILL.md"
    temperature: float = 0.0
    # Completion budget (sent as max_completion_tokens). GLM-5.3 reasons
    # first — with 22 CVEs the reasoning alone needs several thousand
    # tokens, so keep this generous or the answer comes back null
    # (finish_reason=length).
    max_tokens: int = 16384
    timeout_s: int = 600


class AppConfig(BaseModel):
    server: ServerConfig = Field(default_factory=ServerConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    sse: SSEConfig = Field(default_factory=SSEConfig)
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)
    jira: JiraCredentialsConfig = Field(default_factory=JiraCredentialsConfig)
    zstream: ZStreamConfig = Field(default_factory=ZStreamConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    releases_config: str = "releases.yaml"


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = base.copy()
    for key, value in override.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(path: Path | None = None) -> AppConfig:
    config_path = path or _CONFIG_PATH
    if config_path.exists():
        with open(config_path) as f:
            raw = json.load(f)
        return AppConfig.model_validate(raw)
    return AppConfig()


_settings: AppConfig | None = None


def get_settings() -> AppConfig:
    global _settings
    if _settings is None:
        _settings = load_config()
    return _settings
