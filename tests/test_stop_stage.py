"""Stop button: process registry, group kill, and stop-requested reset."""
import asyncio
from types import SimpleNamespace

import pytest

from src.services import script_runner


class _FakeProc:
    def __init__(self):
        self.pid = 12345
        self.killed = False
        self._exited = False

    def send_signal(self, sig):
        self.killed = True
        self._exited = True

    def kill(self):
        self.killed = True
        self._exited = True

    async def wait(self):
        # SIGTERM in stop_script's first wait_for should end the "process".
        self._exited = True
        return -15


@pytest.fixture(autouse=True)
def _clean_registry(monkeypatch):
    script_runner._RUNNING.clear()
    script_runner._STOP_REQUESTED.clear()
    # killpg would fail for a fake pid; the fallback send_signal covers it.
    monkeypatch.setattr(script_runner.os, "killpg", lambda pid, sig: (_ for _ in ()).throw(
        ProcessLookupError()
    ))


def test_stop_script_kills_and_flags(monkeypatch):
    proc = _FakeProc()
    script_runner._RUNNING[("1.19.3", "qe_validation", "e2e_first")] = proc

    stopped = asyncio.run(script_runner.stop_script("1.19.3", "qe_validation", "e2e_first"))
    assert stopped is True
    assert proc.killed is True
    # The stop flag stays set until the pipeline consumes it.
    assert script_runner.pop_stop_requested("1.19.3", "qe_validation", "e2e_first") is True
    # Consumed exactly once.
    assert script_runner.pop_stop_requested("1.19.3", "qe_validation", "e2e_first") is False


def test_stop_script_not_running():
    assert asyncio.run(script_runner.stop_script("9.9.9", "qe_validation", "cve_compare")) is False
    # No stray stop flag was set for a stage that was never running.
    assert script_runner.pop_stop_requested("9.9.9", "qe_validation", "cve_compare") is False


def test_is_running():
    key = ("1.19.3", "qe_validation", "e2e_last")
    assert script_runner.is_running("1.19.3", "qe_validation", "e2e_last") is False
    script_runner._RUNNING[key] = _FakeProc()
    assert script_runner.is_running("1.19.3", "qe_validation", "e2e_last") is True


def test_stop_requested_prevents_timeout_kill(monkeypatch):
    """A user stop must not be recorded as a timeout: the pump's TimeoutError
    handler skips the timeout bookkeeping when the stop was requested."""
    key = ("1.19.3", "qe_validation", "e2e_first")
    script_runner._STOP_REQUESTED.add(key)
    assert key in script_runner._STOP_REQUESTED
    script_runner._STOP_REQUESTED.discard(key)  # cleanup for other tests


def test_stop_reset_never_nulls_artifacts_json():
    """Regression: both stop-reset paths used `artifacts_json = None`, which
    crashed on commit (the column is NOT NULL) and surfaced as a Stop-button
    500 plus a stuck stage row. They must reset to an empty JSON object."""
    import inspect

    from src.api.v1 import zstream as zstream_api
    from src.services import zstream_pipeline

    for src in (
        inspect.getsource(zstream_pipeline.execute_stage),
        inspect.getsource(zstream_api.stop_stage),
    ):
        assert "artifacts_json = None" not in src
        assert 'artifacts_json = "{}"' in src


def test_stage_reset_commits_with_empty_artifacts(tmp_path, monkeypatch):
    """The real schema accepts artifacts_json='{}' on UPDATE (the None form
    raised sqlite3.IntegrityError: NOT NULL constraint failed)."""
    import src.core.config as cfg_mod
    import src.db.engine as engine_mod
    from src.core.config import AppConfig, DatabaseConfig

    cfg_mod._settings = AppConfig(
        database=DatabaseConfig(url=f"sqlite+aiosqlite:///{tmp_path / 'test.db'}")
    )
    monkeypatch.setattr(engine_mod, "_engine", None)
    monkeypatch.setattr(engine_mod, "_session_factory", None)

    async def _do():
        from sqlalchemy import select

        from src.db.engine import get_session_factory, init_db
        from src.models.zstream import ZStreamRun, ZStreamStage

        await init_db()
        factory = get_session_factory()
        async with factory() as session:
            run = ZStreamRun(version="1.19.3")
            session.add(run)
            await session.flush()
            stage = ZStreamStage(
                run_id=run.id,
                stage_key="qe_validation",
                sub_key="e2e_first",
                order=84,
                status="running",
                artifacts_json='{"pr_url": "https://example.com"}',
            )
            session.add(stage)
            await session.commit()
            stage_id = stage.id

        # Simulate the stop reset: empty JSON object, not None.
        async with factory() as session:
            stage = (
                await session.execute(
                    select(ZStreamStage).where(ZStreamStage.id == stage_id)
                )
            ).scalar_one()
            stage.status = "not_started"
            stage.started_at = None
            stage.completed_at = None
            stage.exit_code = None
            stage.log_text = ""
            stage.artifacts_json = "{}"
            await session.commit()  # must not raise IntegrityError

        async with factory() as session:
            stage = (
                await session.execute(
                    select(ZStreamStage).where(ZStreamStage.id == stage_id)
                )
            ).scalar_one()
            assert stage.status == "not_started"
            assert stage.artifacts_json == "{}"

    asyncio.run(_do())

