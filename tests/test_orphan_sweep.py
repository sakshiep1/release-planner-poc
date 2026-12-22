"""Startup orphan sweep and per-script timeout config.

The backend's running-process registry is in-memory; a uvicorn --reload or
crash mid-run leaves stage rows stuck in `running` forever. The startup sweep
(reset_orphaned_stages) resets those rows so the UI and Stop button recover.
"""
import asyncio


def _setup_db(tmp_path, monkeypatch):
    """Point the engine at a fresh sqlite file (mirrors the writeback tests)."""
    import src.core.config as cfg_mod
    import src.db.engine as engine_mod
    from src.core.config import AppConfig, DatabaseConfig

    cfg_mod._settings = AppConfig(
        database=DatabaseConfig(url=f"sqlite+aiosqlite:///{tmp_path / 'test.db'}")
    )
    monkeypatch.setattr(engine_mod, "_engine", None)
    monkeypatch.setattr(engine_mod, "_session_factory", None)


def test_orphan_sweep_resets_running_stages(tmp_path, monkeypatch):
    _setup_db(tmp_path, monkeypatch)

    async def _do():
        from src.db.engine import get_session_factory, init_db
        from src.main import reset_orphaned_stages
        from src.models.zstream import ZStreamRun, ZStreamStage
        from src.services import zstream_pipeline as pipeline

        await init_db()
        factory = get_session_factory()
        async with factory() as session:
            run = ZStreamRun(version="1.19.3")
            session.add(run)
            await session.flush()
            orphan = ZStreamStage(
                run_id=run.id,
                stage_key="qe_validation",
                sub_key="upgrade_first",
                order=82,
                status=pipeline.RUNNING,
            )
            idle = ZStreamStage(
                run_id=run.id,
                stage_key="qe_validation",
                sub_key="upgrade_last",
                order=83,
                status=pipeline.NOT_STARTED,
            )
            session.add_all([orphan, idle])
            await session.commit()
            orphan_id, idle_id = orphan.id, idle.id

        await reset_orphaned_stages()

        async with factory() as session:
            from sqlalchemy import select

            rows = {
                s.id: s
                for s in (
                    await session.execute(
                        select(ZStreamStage).where(ZStreamStage.run_id == run.id)
                    )
                ).scalars()
            }
            assert rows[orphan_id].status == pipeline.FAILED
            assert rows[orphan_id].completed_at is not None
            assert "orphaned" in rows[orphan_id].notes
            assert rows[idle_id].status == pipeline.NOT_STARTED

    asyncio.run(_do())


def test_orphan_sweep_no_op_without_running_stages(tmp_path, monkeypatch):
    _setup_db(tmp_path, monkeypatch)

    async def _do():
        from src.db.engine import get_session_factory, init_db
        from src.main import reset_orphaned_stages

        await init_db()
        await reset_orphaned_stages()  # must not raise on an empty DB

    asyncio.run(_do())


def test_script_timeouts_defaults():
    """Cluster stages get longer than the global timeout_s."""
    from src.core.config import ZStreamConfig

    cfg = ZStreamConfig()
    assert cfg.script_timeouts.get("upgrade_path", cfg.timeout_s) > cfg.timeout_s
    assert cfg.script_timeouts.get("e2e", cfg.timeout_s) > cfg.timeout_s


def test_run_script_uses_per_script_timeout():
    """run_script resolves the timeout from script_timeouts, falling back to
    timeout_s — the timeout is computed before the process spawns."""
    import inspect

    from src.services import script_runner

    src = inspect.getsource(script_runner.run_script)
    assert "cfg.script_timeouts.get(script_key, cfg.timeout_s)" in src
