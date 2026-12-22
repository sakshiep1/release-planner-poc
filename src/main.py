from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src.core.config import get_settings
from src.core.sse import sse_broker
from src.db.engine import init_db
from src.api.v1.router import v1_router

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    await init_db()
    await reset_orphaned_stages()
    await sse_broker.start()
    logger.info("Release Planner API started")
    yield
    await sse_broker.stop()


async def reset_orphaned_stages() -> None:
    """Reset stage rows stuck in `running` after a backend restart/reload.

    The running-process registry is in-memory, and the BackgroundTask that
    finishes a stage dies with the worker — so any stage still marked running
    at startup can only be orphaned (uvicorn --reload mid-run, crash, or a
    killed backend). Reset those rows to `failed` with a note so the UI and
    the Stop button work again instead of spinning forever.
    """
    from datetime import datetime, timezone

    from sqlalchemy import select

    from src.db.engine import get_session_factory
    from src.models.zstream import ZStreamStage
    from src.services import zstream_pipeline as pipeline

    factory = get_session_factory()
    async with factory() as session:
        result = await session.execute(
            select(ZStreamStage).where(ZStreamStage.status == pipeline.RUNNING)
        )
        orphans = list(result.scalars().all())
        if not orphans:
            return
        now = datetime.now(timezone.utc)
        for stage in orphans:
            stage.status = pipeline.FAILED
            stage.completed_at = now
            stage.exit_code = None
            stage.notes = (
                (stage.notes or "")
                + "\n[WARNING] Stage was running when the backend restarted; "
                "reset as failed (orphaned run). Re-run the stage to continue."
            ).lstrip()
        await session.commit()
    logger.warning(
        "Reset %d orphaned running stage(s) after backend restart", len(orphans)
    )


def create_app() -> FastAPI:
    cfg = get_settings()
    logging.basicConfig(level=cfg.server.log_level.upper())

    application = FastAPI(
        title="Cert-Manager Release Planner",
        description="Z-stream release planning tool for cert-manager-operator",
        version="0.1.0",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.server.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.include_router(v1_router, prefix="/api/v1")
    return application


app = create_app()
