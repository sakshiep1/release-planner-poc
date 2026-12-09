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


# ─── Prefill: fetch_operator_branch / fetch_obd_group / prefill_for_version ──

import base64


def _content(text: str) -> dict:
    return {"content": base64.b64encode(text.encode()).decode()}


MAKEFILE = """DEFAULT_VERSION := 1.19.2
CERT_MANAGER_VERSION := v1.19.4
ISTIO_CSR_VERSION := v0.14.2
"""

CSV = """apiVersion: operators.coreos.com/v1alpha1
kind: ClusterServiceVersion
metadata:
  name: cert-manager-operator.v1.19.2
spec:
  version: 1.19.2
  replaces: cert-manager-operator.v1.19.1
"""

GROUP = """name: cert-manager-1.19
vars:
  GO_LATEST: "1.25"
OCP_TARGET_VERSIONS: ["4.18", "4.19", "4.20", "4.21", "4.22"]
"""


@pytest.fixture(autouse=True)
def _clean_detail_cache():
    vd._detail_cache.clear()
    yield
    vd._detail_cache.clear()


def _route(files: dict[str, str]):
    """_get_json stand-in keyed by the URL suffix after /contents/."""

    async def _get(client, url):
        if "/branches?" in url:
            return []
        for path, text in files.items():
            if url.split("/contents/")[-1].split("?")[0] == path:
                return _content(text)
        raise RuntimeError(f"404 {url}")

    return _get


@pytest.mark.asyncio
async def test_prefill_fills_every_field(monkeypatch):
    monkeypatch.setattr(vd, "_get_json", _route({
        "Makefile": MAKEFILE,
        vd.OPERATOR_CSV_PATH: CSV,
    }))
    # Two clients in play (operator repo, ocp-build-data): route both by path.
    async def _get_any(client, url):
        path = url.split("/contents/")[-1].split("?")[0] if "/contents/" in url else None
        if path == "Makefile":
            return _content(MAKEFILE)
        if path == vd.OPERATOR_CSV_PATH:
            return _content(CSV)
        if path == "group.yml":
            return _content(GROUP)
        raise RuntimeError(f"404 {url}")

    monkeypatch.setattr(vd, "_get_json", _get_any)

    out = await vd.prefill_for_version("1.19.3")
    assert out["branch_name"] == "cert-manager-1.19"
    assert out["channel"] == "stable-v1.19"
    assert out["upstream_version"] == "1.19.4"
    assert out["istio_csr_version"] == "0.14.2"
    assert out["replaces_csv"] == "cert-manager-operator.v1.19.1"
    assert out["previous_version"] == "1.19.1"  # the real edge, not the Z-1 guess
    assert out["ocp_versions"] == ["4.18", "4.19", "4.20", "4.21", "4.22"]
    assert out["go_version"] == "1.25"
    assert out["shipped_version"] == "1.19.2"  # CSV spec.version (informational)
    assert out["obd_missing"] is False
    assert "upstream_version" in out["sources"]
    assert "ocp_versions" in out["sources"]
    assert not out["warnings"]


@pytest.mark.asyncio
async def test_prefill_flags_missing_obd_onboarding(monkeypatch):
    """A group with no ocp-build-data must say it needs onboarding with ART."""
    import httpx

    def _make_404():
        # A real httpx.HTTPStatusError carrying a 404 response.
        req = httpx.Request("GET", "https://api.github.com/repos/x/contents/group.yml")
        resp = httpx.Response(404, request=req)
        return httpx.HTTPStatusError("404 not found", request=req, response=resp)

    async def _get(client, url):
        path = url.split("/contents/")[-1].split("?")[0] if "/contents/" in url else None
        if path == "Makefile":
            return _content(MAKEFILE)
        if path == vd.OPERATOR_CSV_PATH:
            return _content(CSV)
        if path == "group.yml":
            raise _make_404()
        raise RuntimeError(f"404 {url}")

    monkeypatch.setattr(vd, "_get_json", _get)

    out = await vd.prefill_for_version("1.19.3")
    assert out["obd_missing"] is True
    assert out["ocp_versions"] == []
    assert any("onboarded with ART" in w for w in out["warnings"])


@pytest.mark.asyncio
async def test_prefill_flags_obd_without_ocp_targets(monkeypatch):
    """group.yml without OCP_TARGET_VERSIONS is also 'not onboarded'."""

    EMPTY_GROUP = "name: cert-manager-1.19\nvars:\n  GO_LATEST: \"1.25\"\n"

    async def _get(client, url):
        path = url.split("/contents/")[-1].split("?")[0] if "/contents/" in url else None
        if path == "Makefile":
            return _content(MAKEFILE)
        if path == vd.OPERATOR_CSV_PATH:
            return _content(CSV)
        if path == "group.yml":
            return _content(EMPTY_GROUP)
        raise RuntimeError(f"404 {url}")

    monkeypatch.setattr(vd, "_get_json", _get)

    out = await vd.prefill_for_version("1.19.3")
    assert out["obd_missing"] is True
    assert out["go_version"] == "1.25"  # GO_LATEST still usable
    assert any("onboarded with ART" in w for w in out["warnings"])


@pytest.mark.asyncio
async def test_prefill_degrades_when_github_unreachable(monkeypatch):
    monkeypatch.setattr(vd, "_get_json", _fail_factory({"n": 0}))
    monkeypatch.setattr(vd, "get_settings", lambda: _settings())

    out = await vd.prefill_for_version("1.19.3")
    # Naming conventions still fill branch / channel / CSV / Z-1 replaces.
    assert out["branch_name"] == "cert-manager-1.19"
    assert out["channel"] == "stable-v1.19"
    assert out["replaces_csv"] == "cert-manager-operator.v1.19.2"
    # Live data is gone and the caller is told why.
    assert out["ocp_versions"] == []
    assert out["go_version"] == ""
    assert out["warnings"]


@pytest.mark.asyncio
async def test_prefill_rejects_unparseable_version(monkeypatch):
    out = await vd.prefill_for_version("not-a-version")
    assert out["branch_name"] == ""
    assert out["warnings"]


def test_branch_for_version():
    assert vd.branch_for_version("1.19.3") == "cert-manager-1.19"
    assert vd.branch_for_version("v1.20.1") == "cert-manager-1.20"
    assert vd.branch_for_version("1.") == ""


def test_csv_previous_version():
    assert vd._csv_previous_version("cert-manager-operator.v1.19.1") == "1.19.1"
    assert vd._csv_previous_version("") == ""
    assert vd._csv_previous_version("garbage") == ""


@pytest.mark.asyncio
async def test_detail_fetch_failure_starts_backoff(monkeypatch):
    calls = {"n": 0}
    monkeypatch.setattr(vd, "_get_json", _fail_factory(calls))
    monkeypatch.setattr(vd, "get_settings", lambda: _settings())

    res = await vd.fetch_obd_group("cert-manager-1.19")
    assert res["error"]
    # Within the backoff window: no new HTTP attempt, error served from cache.
    res2 = await vd.fetch_obd_group("cert-manager-1.19")
    assert calls["n"] == 1
    assert res2["error"]
