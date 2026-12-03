from __future__ import annotations

import logging
from pathlib import Path
from typing import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from src.core.config import get_settings
from src.db.base import Base

logger = logging.getLogger(__name__)

_engine = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def _ensure_data_dir(url: str) -> None:
    if url.startswith("sqlite"):
        db_path = url.split("///")[-1]
        parent = Path(db_path).parent
        parent.mkdir(parents=True, exist_ok=True)


def get_engine():
    global _engine
    if _engine is None:
        cfg = get_settings().database
        _ensure_data_dir(cfg.url)
        _engine = create_async_engine(cfg.url, echo=cfg.echo)
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            get_engine(), class_=AsyncSession, expire_on_commit=False
        )
    return _session_factory


async def init_db() -> None:
    # Import all models so Base.metadata knows all tables
    import src.models  # noqa: F401

    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    # Lightweight migration: add columns that may not exist in older DBs
    async with engine.begin() as conn:
        for table, col, col_type, default in [
            ("branch_cves", "linked_jira_tickets_json", "TEXT", "'[]'"),
            ("zstream_runs", "cve_recheck_pending", "BOOLEAN", "0"),
            ("zstream_runs", "selected_cve_ids_json", "TEXT", "'[]'"),
            ("zstream_runs", "istio_csr_version", "TEXT", "''"),
            ("zstream_runs", "previous_upstream_version", "TEXT", "''"),
            ("zstream_runs", "previous_istio_csr_version", "TEXT", "''"),
            ("zstream_runs", "cve_jql", "TEXT", "''"),
            ("zstream_runs", "chaibot_prompt", "TEXT", "''"),
            ("zstream_runs", "cve_buckets_json", "TEXT", "'{}'"),
        ]:
            try:
                await conn.execute(
                    text(f"ALTER TABLE {table} ADD COLUMN {col} {col_type} DEFAULT {default}")
                )
                logger.info("Added column %s.%s", table, col)
            except Exception:
                pass  # column already exists

    logger.info("Database tables created")


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    factory = get_session_factory()
    async with factory() as session:
        yield session
