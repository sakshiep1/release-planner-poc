"""Z-Stream automation models: one pipeline run per operator product version."""
from __future__ import annotations

import uuid
from datetime import date, datetime, timezone

from sqlalchemy import Boolean, Date, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from src.db.base import Base


class ZStreamRun(Base):
    """A single z-stream automation pipeline, keyed by operator product version.

    One run per version is enforced by the unique constraint on `version`
    (e.g. "1.18.2"). Branch / channel / CSV metadata are plain editable
    fields so the versioning scheme can evolve without a schema redesign.
    """

    __tablename__ = "zstream_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    version: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    branch_name: Mapped[str] = mapped_column(String(128), default="")
    previous_version: Mapped[str] = mapped_column(String(32), default="")
    channel: Mapped[str] = mapped_column(String(64), default="")
    csv_name: Mapped[str] = mapped_column(String(128), default="")
    replaces_csv: Mapped[str] = mapped_column(String(128), default="")
    upstream_version: Mapped[str] = mapped_column(String(32), default="")
    # Operand version targets for this z-stream (seeded by the rebase check)
    istio_csr_version: Mapped[str] = mapped_column(String(32), default="")
    previous_upstream_version: Mapped[str] = mapped_column(String(32), default="")
    previous_istio_csr_version: Mapped[str] = mapped_column(String(32), default="")
    ocp_versions_json: Mapped[str] = mapped_column(Text, default="[]")
    target_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    jira_key: Mapped[str] = mapped_column(String(32), default="")
    status: Mapped[str] = mapped_column(String(16), default="in_progress")
    # Set when a rebase PR lands: the rebase may fix or introduce CVEs, so the
    # CVE analysis must be re-run before the pipeline continues.
    cve_recheck_pending: Mapped[bool] = mapped_column(Boolean, default=False)
    # CVEs picked from the Release Planner matrix for this z-stream release.
    selected_cve_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    # Last JQL used to pick CVEs, and the generated chai-bot prompt.
    cve_jql: Mapped[str] = mapped_column(Text, default="")
    chaibot_prompt: Mapped[str] = mapped_column(Text, default="")
    # CVE triage output from the zstream-cve-triage skill/LLM: JSON-encoded
    # {bucket: [cve...]} categorization and the chai-bot prompt (which carries
    # the per-bucket PR-raising steps).
    cve_buckets_json: Mapped[str] = mapped_column(Text, default="{}")
    release_yaml_text: Mapped[str] = mapped_column(Text, default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class ZStreamStage(Base):
    """A single stage (or QE sub-action) within a z-stream run."""

    __tablename__ = "zstream_stages"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    run_id: Mapped[str] = mapped_column(String(36), ForeignKey("zstream_runs.id"), index=True)
    stage_key: Mapped[str] = mapped_column(String(32), index=True)
    sub_key: Mapped[str] = mapped_column(String(32), default="")
    order: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(16), default="not_started")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    artifacts_json: Mapped[str] = mapped_column(Text, default="{}")
    log_text: Mapped[str] = mapped_column(Text, default="")
    notes: Mapped[str] = mapped_column(Text, default="")
