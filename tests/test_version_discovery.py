"""Failure backoff in GitHub version discovery.

A rate-limited GitHub API must not be retried on every dashboard poll: the
first failure starts a backoff window during which discover_available_versions()
returns the error (and any cached rows) without making new HTTP calls.
"""
from __future__ import annotations

import pytest

vd = pytest.importorskip("src.services.version_discovery")


def _reset_cache():
    vd._cache.update(
        {"at": 0.0, "rows": [], "source": "", "error": "", "failed_at": 0.0}
    )


@pytest.fixture(autouse=True)
def _clean_cache():
    _reset_cache()
    yield
    _reset_cache()


def _settings():
    from src.core.config import AppConfig

    cfg = AppConfig()
    cfg.zstream.rebase_repos = {
        "cert-manager": {"downstream": "openshift/cert-manager-operator"}
    }
    return cfg


def _fail_factory(calls):
    async def _fail(client, url):
        calls["n"] += 1
        raise RuntimeError("403 rate limit exceeded")

    return _fail


@pytest.mark.asyncio
async def test_failure_starts_backoff(monkeypatch):
    calls = {"n": 0}
    monkeypatch.setattr(vd, "_get_json", _fail_factory(calls))
    monkeypatch.setattr(vd, "get_settings", lambda: _settings())

    res = await vd.discover_available_versions()
    assert res["error"]
    assert res["versions"] == []
    assert calls["n"] == 1  # one attempt, then it failed


@pytest.mark.asyncio
async def test_backoff_returns_cached_rows_without_retry(monkeypatch):
    calls = {"n": 0}
    monkeypatch.setattr(vd, "_get_json", _fail_factory(calls))
    monkeypatch.setattr(vd, "get_settings", lambda: _settings())

    await vd.discover_available_versions()
    # Pretend an older successful run left rows in the cache.
    vd._cache["rows"] = [{"version": "1.18.2", "branch": "cert-manager-1.18"}]
    res = await vd.discover_available_versions()
    assert calls["n"] == 1  # backoff: no new HTTP attempt
    assert res["versions"] == [{"version": "1.18.2", "branch": "cert-manager-1.18"}]


@pytest.mark.asyncio
async def test_retry_after_backoff_window(monkeypatch):
    calls = {"n": 0}
    monkeypatch.setattr(vd, "_get_json", _fail_factory(calls))
    monkeypatch.setattr(vd, "get_settings", lambda: _settings())

    await vd.discover_available_versions()
    # The failure was FAIL_BACKOFF_S ago — a new attempt is allowed.
    vd._cache["failed_at"] = 0.0
    await vd.discover_available_versions()
    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_force_bypasses_backoff(monkeypatch):
    calls = {"n": 0}
    monkeypatch.setattr(vd, "_get_json", _fail_factory(calls))
    monkeypatch.setattr(vd, "get_settings", lambda: _settings())

    await vd.discover_available_versions()
    await vd.discover_available_versions(force=True)
    assert calls["n"] == 2
