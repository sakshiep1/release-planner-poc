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


def test_derive_prefers_stage_green_digests(state_file, monkeypatch):
    """Once ART/Konflux records phases.stage_green (after the manual Konflux
    release lands images on registry.stage.redhat.io), derive_qe_inputs must
    read the real digests — not the stale phase_3f_fbc_catalog path, and not
    fall back to a tag guess when a real digest is on record."""
    monkeypatch.setattr(
        qe_inputs,
        "_load",
        lambda v: {
            "versions": {
                "cert-manager-operator": {"current": "v1.18.1", "new": "v1.18.2"},
                "jetstack-cert-manager": {"current": "v1.18.5-1", "new": "v1.18.6-1"},
                "cert-manager-istio-csr": {"current": "v0.14.1", "new": "v0.14.2"},
            },
            "qe": {"channel": "stable-v1.18"},
            "catalog_versions": ["v4.18"],
            "phases": {
                "stage_green": {
                    "staged_bundle_digest": "sha256:bundledigest",
                    "staged_index_pullspec": (
                        "quay.io/cm/cert-manager-operator-index@sha256:indexdigest"
                    ),
                    "staged_digests": {
                        "operator": "sha256:opdigest",
                        "jetstack": "sha256:jsdigest",
                        # acmesolver intentionally missing -> falls back to tag guess
                        "istio-csr": "sha256:icdigest",
                    },
                }
            },
        },
    )

    d = qe_inputs.derive_qe_inputs("1.18.2")
    assert d["bundle_digest"] == "sha256:bundledigest"
    assert d["staged_index_pullspec"] == (
        "quay.io/cm/cert-manager-operator-index@sha256:indexdigest"
    )

    by_name = {c["name"]: c["to_image"] for c in d["components"]}
    assert by_name["cert-manager-operator"] == (
        "registry.stage.redhat.io/cert-manager/cert-manager-operator-rhel9@sha256:opdigest"
    )
    assert by_name["jetstack-cert-manager"] == (
        "registry.stage.redhat.io/cert-manager/jetstack-cert-manager-rhel9@sha256:jsdigest"
    )
    assert by_name["cert-manager-istio-csr"] == (
        "registry.stage.redhat.io/cert-manager/cert-manager-istio-csr-rhel9@sha256:icdigest"
    )
    # No staged digest recorded for acmesolver yet -> tag-based guess.
    assert by_name["jetstack-cert-manager-acmesolver"] == (
        "registry.stage.redhat.io/cert-manager/jetstack-cert-manager-acmesolver-rhel9:v1.18.6-1"
    )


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


def _fake_release_repo(tmp_path):
    """A minimal cert-manager-operator-release checkout with v4.18 catalog."""
    pkg = tmp_path / "repo" / "catalogs" / "v4.18" / "catalog" / "openshift-cert-manager-operator"
    pkg.mkdir(parents=True)
    (pkg / "channel.yaml").write_text(
        "entries:\n"
        "- name: cert-manager-operator.v1.18.1\n"
        "  replaces: cert-manager-operator.v1.18.0\n"
        "- name: cert-manager-operator.v1.18.2\n"
        "  replaces: cert-manager-operator.v1.18.1\n"
        "name: stable-v1.18\n"
        "package: openshift-cert-manager-operator\n"
        "schema: olm.channel\n"
    )
    reg = "registry.redhat.io/cert-manager"
    (pkg / "bundle-v1.18.1.yaml").write_text(
        "schema: olm.bundle\n"
        "name: cert-manager-operator.v1.18.1\n"
        f"image: {reg}/cert-manager-operator-bundle@sha256:bbbbbbbb\n"
        "relatedImages:\n"
        f"- name: ''\n  image: {reg}/cert-manager-operator-rhel9:v1.18.1@sha256:0000aaaa\n"
        f"- name: cert-manager-istiocsr\n  image: {reg}/cert-manager-istio-csr-rhel9:v0.14.1-1@sha256:0000cccc\n"
        f"- name: cert-manager-webhook\n  image: {reg}/jetstack-cert-manager-rhel9:v1.18.5-1@sha256:0000dddd\n"
        f"- name: cert-manager-acmesolver\n  image: {reg}/jetstack-cert-manager-acmesolver-rhel9:v1.18.5-1@sha256:0000eeee\n"
    )
    return tmp_path / "repo"


def test_resolve_from_catalog(state_file, tmp_path, monkeypatch):
    repo = _fake_release_repo(tmp_path)
    monkeypatch.setattr(qe_inputs, "_release_repo_dir", lambda: str(repo))

    r = qe_inputs.resolve_from_catalog("1.18.2")
    assert r["previous_version"] == "1.18.1"
    assert r["source_catalog"] == "v4.18"
    assert r["warnings"] == []

    by = {c["name"]: c["from_image"] for c in r["components"]}
    reg = "registry.redhat.io/cert-manager"
    assert by["cert-manager-operator"] == f"{reg}/cert-manager-operator-rhel9@sha256:0000aaaa"
    assert by["cert-manager-istio-csr"] == f"{reg}/cert-manager-istio-csr-rhel9@sha256:0000cccc"
    assert by["jetstack-cert-manager"] == f"{reg}/jetstack-cert-manager-rhel9@sha256:0000dddd"
    assert by["jetstack-cert-manager-acmesolver"] == (
        f"{reg}/jetstack-cert-manager-acmesolver-rhel9@sha256:0000eeee"
    )


def test_resolve_from_catalog_no_repo(state_file, monkeypatch):
    monkeypatch.setattr(qe_inputs, "_release_repo_dir", lambda: "")
    with pytest.raises(RuntimeError, match="cert-manager-operator-release"):
        qe_inputs.resolve_from_catalog("1.18.2")


def test_resolve_previous_skip_pattern(tmp_path, monkeypatch):
    """1.19.z all `replaces` 1.18.1 (skip chain) — previous must be 1.19.2, not 1.18.1."""
    pkg = tmp_path / "repo" / "catalogs" / "v4.21" / "catalog" / "openshift-cert-manager-operator"
    pkg.mkdir(parents=True)
    (pkg / "channel.yaml").write_text(
        "entries:\n"
        "- name: cert-manager-operator.v1.19.0\n  replaces: cert-manager-operator.v1.18.1\n"
        "- name: cert-manager-operator.v1.19.1\n  replaces: cert-manager-operator.v1.18.1\n"
        "- name: cert-manager-operator.v1.19.2\n  replaces: cert-manager-operator.v1.18.1\n"
        "- name: cert-manager-operator.v1.19.3\n  replaces: cert-manager-operator.v1.18.1\n"
        "name: stable-v1.19\n"
        "package: openshift-cert-manager-operator\n"
        "schema: olm.channel\n"
    )
    reg = "registry.redhat.io/cert-manager"
    (pkg / "bundle-v1.19.2.yaml").write_text(
        "relatedImages:\n"
        f"- name: ''\n  image: {reg}/cert-manager-operator-rhel9:v1.19.2@sha256:1192aaaa\n"
    )
    monkeypatch.setattr(qe_inputs, "_release_repo_dir", lambda: str(tmp_path / "repo"))
    # state records no previous -> forces the channel version-order heuristic
    monkeypatch.setattr(
        qe_inputs,
        "_load",
        lambda v: {
            "versions": {"cert-manager-operator": {"new": "1.19.3"}},
            "qe": {"channel": "stable-v1.19"},
            "catalog_versions": ["v4.21"],
        },
    )

    r = qe_inputs.resolve_from_catalog("1.19.3")
    assert r["previous_version"] == "1.19.2"
    by = {c["name"]: c["from_image"] for c in r["components"]}
    assert by["cert-manager-operator"].endswith("@sha256:1192aaaa")
