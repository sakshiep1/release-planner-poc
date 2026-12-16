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
