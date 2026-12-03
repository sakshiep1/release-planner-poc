"""QE Validation form: derive from and persist into release-state.yaml."""
from types import SimpleNamespace

import pytest

from src.services import qe_inputs, release_state


def _run():
    return SimpleNamespace(
        version="1.18.2",
        previous_version="1.18.1",
        branch_name="cert-manager-1.18",
        channel="stable-v1.18",
        ocp_versions_json='["4.18", "4.19", "4.20"]',
        selected_cve_ids_json='["CVE-2025-1111"]',
        jira_key="CM-1",
        upstream_version="1.18.2",
        previous_upstream_version="1.18.1",
        istio_csr_version="0.14.2",
        previous_istio_csr_version="0.14.1",
    )


@pytest.fixture
def state_file(tmp_path, monkeypatch):
    (tmp_path / "releases").mkdir()
    monkeypatch.setattr(release_state, "automation_root", lambda: tmp_path)
    release_state.write_state("1.18.2", release_state.render_state(_run()))
    return tmp_path


def test_derive_component_pairs(state_file):
    d = qe_inputs.derive_qe_inputs("1.18.2")
    assert d["version"] == "1.18.2"
    assert d["previous_version"] == "1.18.1"
    assert d["channel"] == "stable-v1.18"
    assert d["catalog_versions"] == ["v4.18", "v4.19", "v4.20"]

    by_name = {c["name"]: c for c in d["components"]}
    op = by_name["cert-manager-operator"]
    assert op["from_image"] == (
        "registry.redhat.io/cert-manager/cert-manager-operator-rhel9:v1.18.1"
    )
    assert op["to_image"] == (
        "registry.stage.redhat.io/cert-manager/cert-manager-operator-rhel9:v1.18.2"
    )
    # Per-OCP index rows are created empty for the user to fill.
    assert [r["ocp"] for r in d["index_images"]] == ["4.18", "4.19", "4.20"]
    assert all(r["image"] == "" for r in d["index_images"])


def test_save_roundtrip_post_build_fields(state_file):
    d = qe_inputs.derive_qe_inputs("1.18.2")
    d["bundle_digest"] = "sha256:abc123"
    d["components"][0]["to_image"] = (
        "registry.stage.redhat.io/cert-manager/cert-manager-operator-rhel9:v1.18.2-build3"
    )
    d["index_images"][0]["image"] = "quay.io/cm/cert-manager-operator-index-4-18:sha256:deadbeef"
    qe_inputs.save_qe_inputs("1.18.2", d)

    again = qe_inputs.derive_qe_inputs("1.18.2")
    assert again["bundle_digest"] == "sha256:abc123"
    assert again["components"][0]["to_image"].endswith("v1.18.2-build3")
    idx = {r["ocp"]: r["image"] for r in again["index_images"]}
    assert idx["4.18"] == "quay.io/cm/cert-manager-operator-index-4-18:sha256:deadbeef"


def test_save_requires_existing_state(tmp_path, monkeypatch):
    (tmp_path / "releases").mkdir()
    monkeypatch.setattr(release_state, "automation_root", lambda: tmp_path)
    with pytest.raises(FileNotFoundError):
        qe_inputs.save_qe_inputs("9.9.9", {"channel": "x"})


def test_read_qe_result_missing(state_file):
    r = qe_inputs.read_qe_result("1.18.2", "cert-manager-operator")
    assert r["exists"] is False
    assert r["log"] == ""
