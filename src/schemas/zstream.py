from __future__ import annotations

from datetime import date, datetime
from typing import Any

from pydantic import BaseModel


class ZStreamStageOut(BaseModel):
    id: str
    stage_key: str
    sub_key: str = ""
    order: int = 0
    title: str = ""
    kind: str = "script"
    status: str = "not_started"
    started_at: datetime | None = None
    completed_at: datetime | None = None
    exit_code: int | None = None
    artifacts: dict[str, Any] = {}
    notes: str = ""
    script_available: bool = False
    unlocked: bool = True
    optional: bool = False

    model_config = {"from_attributes": True}


class ZStreamRunOut(BaseModel):
    id: str
    version: str
    branch_name: str = ""
    previous_version: str = ""
    channel: str = ""
    csv_name: str = ""
    replaces_csv: str = ""
    upstream_version: str = ""
    istio_csr_version: str = ""
    previous_upstream_version: str = ""
    previous_istio_csr_version: str = ""
    ocp_versions: list[str] = []
    target_date: date | None = None
    jira_key: str = ""
    status: str = "in_progress"
    cve_recheck_pending: bool = False
    selected_cve_ids: list[str] = []
    cve_jql: str = ""
    chaibot_prompt: str = ""
    cve_buckets: dict[str, list[str]] = {}
    cve_pr_prompts: list[dict[str, Any]] = []
    notes: str = ""
    created_at: datetime
    updated_at: datetime
    stages: list[ZStreamStageOut] = []

    model_config = {"from_attributes": True}


class ZStreamRunSummary(BaseModel):
    version: str
    branch_name: str = ""
    status: str = "in_progress"
    jira_key: str = ""
    created_at: datetime

    model_config = {"from_attributes": True}


class CreateRunRequest(BaseModel):
    """Stage 0 — create the release tracker and the pipeline run."""

    version: str
    branch_name: str = ""
    previous_version: str = ""
    channel: str = ""
    csv_name: str = ""
    replaces_csv: str = ""
    upstream_version: str = ""
    istio_csr_version: str = ""
    ocp_versions: list[str] = []
    target_date: date | None = None
    notes: str = ""
    create_jira_ticket: bool = False
    existing_jira_key: str = ""


class RunStageRequest(BaseModel):
    sub_key: str = ""
    force: bool = False
    extra_args: list[str] = []


class ManualStageUpdate(BaseModel):
    status: str | None = None
    notes: str | None = None
    artifacts: dict[str, Any] | None = None


class ReleaseYamlUpdate(BaseModel):
    content: str
    mark_completed: bool = False


class CveSelectionUpdate(BaseModel):
    cve_ids: list[str]
    mark_completed: bool = False
    jql: str | None = None


class RebaseInputsUpdate(BaseModel):
    """NEW_*/OLD_* versions passed to rebase_automation.sh."""
    upstream_version: str | None = None
    istio_csr_version: str | None = None
    previous_version: str | None = None
    previous_upstream_version: str | None = None
    previous_istio_csr_version: str | None = None


class JqlSearchRequest(BaseModel):
    jql: str
    max_results: int = 200


class JqlCveHit(BaseModel):
    cve_id: str
    jira_key: str
    summary: str = ""
    status: str = ""
    severity: str = "UNKNOWN"
    cvss_score: float | None = None
    due_date: str = ""
    affected_image: str = ""


class JqlSearchOut(BaseModel):
    jql: str
    count: int
    results: list[JqlCveHit] = []


class ReleaseYamlOut(BaseModel):
    version: str
    content: str
    status: str
    path: str = ""
    exists_on_disk: bool = False


class StageLogOut(BaseModel):
    stage_key: str
    sub_key: str = ""
    status: str
    exit_code: int | None = None
    log: str = ""


class ZStreamScriptInfo(BaseModel):
    key: str
    title: str
    path: str = ""
    available: bool = False


# ─── QE Validation form ──────────────────────────────────────────
class QeComponentImage(BaseModel):
    name: str
    # prod image (compare "from"); derived from versions.*.current
    from_image: str = ""
    # staged image (compare "to"); filled after the ART build
    to_image: str = ""


class QeIndexImage(BaseModel):
    ocp: str
    # FBC / staged index image for this OCP version (after ART build)
    image: str = ""


class QeInputs(BaseModel):
    version: str = ""
    previous_version: str = ""
    channel: str = ""
    catalog_versions: list[str] = []
    components: list[QeComponentImage] = []
    # Post-ART-build fields
    bundle_digest: str = ""
    staged_index_pullspec: str = ""
    index_images: list[QeIndexImage] = []
    state_exists: bool = False


class QeResultOut(BaseModel):
    component: str
    log: str = ""
    fixed_cves: list[str] = []
    exists: bool = False


class ResolveDigestOut(BaseModel):
    bundle_digest: str


class ResolveCatalogComponent(BaseModel):
    name: str
    from_image: str = ""


class ResolveCatalogOut(BaseModel):
    # previous (prod) version read from channel.yaml
    previous_version: str = ""
    # per-component "from" (previous prod) images read from that version's bundle
    components: list[ResolveCatalogComponent] = []
    # which catalog dir the bundle was read from (e.g. v4.18)
    source_catalog: str = ""
    warnings: list[str] = []
