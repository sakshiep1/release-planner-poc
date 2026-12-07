"""One-scan-at-a-time guard on POST /scans/run (409 while a scan is active)."""
from __future__ import annotations

import pytest

scans = pytest.importorskip("src.api.v1.scans")
scan_schemas = pytest.importorskip("src.schemas.scan")


class _BackgroundTasks:
    """Minimal stand-in for Starlette's BackgroundTasks."""

    def __init__(self):
        self.tasks = []

    def add_task(self, fn):
        self.tasks.append(fn)


def _req():
    return scan_schemas.ScanRequest(scan_type="full", branches=["cert-manager-1.18"])


@pytest.fixture(autouse=True)
def _reset_flag():
    scans._scan_active = False
    yield
    scans._scan_active = False


@pytest.mark.asyncio
async def test_first_scan_is_accepted():
    bt = _BackgroundTasks()
    await scans.trigger_scan(db=None, req=_req(), background_tasks=bt)
    assert len(bt.tasks) == 1
    assert scans._scan_active is True


@pytest.mark.asyncio
async def test_second_scan_is_rejected_with_409():
    from fastapi import HTTPException

    await scans.trigger_scan(db=None, req=_req(), background_tasks=_BackgroundTasks())
    with pytest.raises(HTTPException) as exc:
        await scans.trigger_scan(db=None, req=_req(), background_tasks=_BackgroundTasks())
    assert exc.value.status_code == 409


@pytest.mark.asyncio
async def test_flag_released_when_scan_task_fails(monkeypatch):
    """The background task clears the flag even when the pipeline raises."""
    bt = _BackgroundTasks()
    await scans.trigger_scan(db=None, req=_req(), background_tasks=bt)

    def _boom():
        raise RuntimeError("boom")

    monkeypatch.setattr(scans, "get_session_factory", _boom)
    with pytest.raises(RuntimeError):
        await bt.tasks[0]()
    assert scans._scan_active is False

    # And a new scan can be started afterwards.
    bt2 = _BackgroundTasks()
    await scans.trigger_scan(db=None, req=_req(), background_tasks=bt2)
    assert len(bt2.tasks) == 1
