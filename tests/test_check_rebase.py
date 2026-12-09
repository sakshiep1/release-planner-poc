"""Tests for the z-stream rebase check (scripts/check_rebase.py).

Pure logic plus main() with the GitHub API stubbed — no network.
"""
from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_rebase.py"
_spec = importlib.util.spec_from_file_location("check_rebase", _SCRIPT)
check_rebase = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_rebase)

CM_TAGS = ["v1.21.3", "v1.21.0-alpha.1", "v1.19.6", "v1.18.7", "v1.18.6", "v1.18.0", "latest"]
CSR_TAGS = ["v0.19.1", "v0.15.0", "v0.14.3", "v0.14.2"]


class TestHelpers:
    def test_line_of(self):
        assert check_rebase.line_of("v1.18.6") == "1.18"
        assert check_rebase.line_of("0.14.2") == "0.14"
        assert check_rebase.line_of("") == ""
        assert check_rebase.line_of("$(DEFAULT_VERSION)") == ""

    @pytest.mark.parametrize("raw,want", [
        ("1.18", "1.18"), ("v1.18", "1.18"), ("1.18.x", "1.18"),
        ("", ""), ("1", ""), ("1.18.6", ""), ("abc", ""),
    ])
    def test_normalize_line(self, raw, want):
        assert check_rebase.normalize_line(raw) == want

    def test_newest_ignores_prereleases_and_other_lines(self):
        assert check_rebase.newest(CM_TAGS) == "v1.21.3"
        assert check_rebase.newest(CM_TAGS, "1.18") == "v1.18.7"
        assert check_rebase.newest(CM_TAGS, "1.20") == ""


class TestEvaluate:
    def test_patch_available_on_same_line(self):
        r = check_rebase.evaluate("v1.18.6", CM_TAGS)
        assert r["line"] == "1.18"
        assert r["latest"] == "v1.18.7"
        assert r["rebase_available"] is True
        assert r["state"] == "rebase available"
        assert r["newer_minor"] == "v1.21.3"  # information only

    def test_newer_minor_alone_is_not_a_rebase(self):
        """The bug: newest upstream v1.21.3 must NOT make a 1.18 pin 'rebase available'."""
        r = check_rebase.evaluate("v1.18.7", CM_TAGS)
        assert r["latest"] == "v1.18.7"
        assert r["rebase_available"] is False
        assert r["state"] == "up to date"
        assert r["latest_any"] == "v1.21.3"
        assert r["newer_minor"] == "v1.21.3"

    def test_istio_csr_uses_its_own_line(self):
        r = check_rebase.evaluate("v0.14.2", CSR_TAGS)
        assert r["line"] == "0.14"
        assert r["latest"] == "v0.14.3"
        assert r["rebase_available"] is True

    def test_explicit_minor_overrides_pinned_line(self):
        r = check_rebase.evaluate("v1.18.6", CM_TAGS, "1.19")
        assert r["line"] == "1.19"
        assert r["latest"] == "v1.19.6"

    def test_unreadable_current_suggests_nothing(self):
        r = check_rebase.evaluate("", CM_TAGS)
        assert r["state"] == "unknown"
        assert r["rebase_available"] is False
        assert r["latest"] == ""

    def test_unreadable_current_with_line_is_unknown(self):
        r = check_rebase.evaluate("", CM_TAGS, "1.18")
        assert r["state"] == "unknown"
        assert r["rebase_available"] is False

    def test_upstream_api_error(self):
        r = check_rebase.evaluate("v1.18.6", None)
        assert r["state"] == "unknown"
        assert r["rebase_available"] is False

    def test_no_release_on_line(self):
        r = check_rebase.evaluate("v1.20.0", CM_TAGS)
        assert r["state"] == "unknown"
        assert r["rebase_available"] is False
        assert r["newer_minor"] == "v1.21.3"


def _makefile(cm: str, csr: str) -> dict:
    text = f"CERT_MANAGER_VERSION ?= {cm}\nISTIO_CSR_VERSION ?= {csr}\n"
    return {"content": base64.b64encode(text.encode()).decode()}


def _config(tmp_path: Path) -> Path:
    def comp(upstream: str, var: str) -> dict:
        return {
            "upstream": upstream,
            "downstream": "openshift/cert-manager-operator",
            "makefile_var": var,
            "minor": "",
        }

    cfg = {"zstream": {"rebase_repos": {
        "jetstack": comp("cert-manager/cert-manager", "CERT_MANAGER_VERSION"),
        "istio-csr": comp("cert-manager/istio-csr", "ISTIO_CSR_VERSION"),
    }}}
    path = tmp_path / "config.json"
    path.write_text(json.dumps(cfg))
    return path


def _run_main(monkeypatch, tmp_path, capsys, makefile):
    cfg_path = _config(tmp_path)

    def fake_get(url: str, token: str):
        if "cert-manager/cert-manager/tags" in url:
            return [{"name": t} for t in CM_TAGS]
        if "cert-manager/istio-csr/tags" in url:
            return [{"name": t} for t in CSR_TAGS]
        if "contents/Makefile" in url:
            return makefile
        return None

    monkeypatch.setattr(check_rebase, "_get", fake_get)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(
        "sys.argv",
        ["check_rebase.py", "--config", str(cfg_path), "--branch", "cert-manager-1.18"],
    )
    rc = check_rebase.main()
    out = capsys.readouterr().out
    line = next(l for l in out.splitlines() if l.startswith("::artifact::"))
    return rc, out, json.loads(line[len("::artifact::"):])


class TestMain:
    def test_newer_minor_ignored_when_line_up_to_date(self, monkeypatch, tmp_path, capsys):
        rc, out, art = _run_main(monkeypatch, tmp_path, capsys, _makefile("v1.18.7", "v0.14.3"))
        assert rc == 0
        assert art["rebase_available"] is False
        cm, csr = art["components"]
        assert (cm["line"], cm["current"], cm["latest"], cm["newer_minor"]) == (
            "1.18", "1.18.7", "1.18.7", "1.21.3")
        assert (csr["line"], csr["latest"], csr["newer_minor"]) == ("0.14", "0.14.3", "0.19.1")
        assert "y-stream" in out

    def test_patch_rebase_found(self, monkeypatch, tmp_path, capsys):
        rc, _, art = _run_main(monkeypatch, tmp_path, capsys, _makefile("v1.18.6", "v0.14.2"))
        assert rc == 0
        assert art["rebase_available"] is True
        cm, csr = art["components"]
        assert cm["latest"] == "1.18.7" and cm["rebase_available"] is True
        assert csr["latest"] == "0.14.3" and csr["rebase_available"] is True

    def test_makefile_unreadable_is_unknown(self, monkeypatch, tmp_path, capsys):
        rc, out, art = _run_main(monkeypatch, tmp_path, capsys, None)
        assert rc == 0
        assert art["rebase_available"] is False
        assert all(c["state"] == "unknown" and c["latest"] == "" for c in art["components"])
        assert "could not check" in out

    def test_invalid_minor_rejected(self, monkeypatch, tmp_path):
        cfg = tmp_path / "config.json"
        cfg.write_text(json.dumps({"zstream": {"rebase_repos": {
            "jetstack": {"upstream": "cert-manager/cert-manager"}}}}))
        monkeypatch.setattr(check_rebase, "_get", lambda u, t: None)
        monkeypatch.setattr("sys.argv", ["x", "--config", str(cfg), "--minor", "1.18.6"])
        assert check_rebase.main() == 2
