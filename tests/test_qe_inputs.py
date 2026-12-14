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
    # The fixture bundle has no trust-manager image -> flagged, not fatal.
    assert any("trust-manager" in w for w in r["warnings"])

    by = {c["name"]: c["from_image"] for c in r["components"]}
    reg = "registry.redhat.io/cert-manager"
    assert by["cert-manager-operator"] == f"{reg}/cert-manager-operator-rhel9@sha256:0000aaaa"
    assert by["cert-manager-istio-csr"] == f"{reg}/cert-manager-istio-csr-rhel9@sha256:0000cccc"
    assert by["jetstack-cert-manager"] == f"{reg}/jetstack-cert-manager-rhel9@sha256:0000dddd"
    assert by["jetstack-cert-manager-acmesolver"] == (
        f"{reg}/jetstack-cert-manager-acmesolver-rhel9@sha256:0000eeee"
    )
    assert by["cert-manager-trust-manager"] == ""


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


# ─── resolve_stage_images (the "Get stage images" button) ──────────────────
def _fake_fbc_catalog() -> str:
    """A rendered ART FBC catalog.yaml: two bundle entries (prev + new)."""
    reg = "registry.redhat.io/cert-manager"
    return f"""---
schema: olm.channel
name: stable-v1.19
entries:
- name: cert-manager-operator.v1.19.2
- name: cert-manager-operator.v1.19.3
---
schema: olm.bundle
name: cert-manager-operator.v1.19.2
image: {reg}/cert-manager-operator-bundle@sha256:prevbundle
relatedImages:
- name: operator
  image: {reg}/cert-manager-operator-rhel9:v1.19.2@sha256:prevop
- name: jetstack
  image: {reg}/jetstack-cert-manager-rhel9:v1.19.6-1@sha256:prevjs
- name: acmesolver
  image: {reg}/jetstack-cert-manager-acmesolver-rhel9:v1.19.6-1@sha256:prevacme
- name: istio-csr
  image: {reg}/cert-manager-istio-csr-rhel9:v0.16.0@sha256:previcsr
- name: trust-manager
  image: {reg}/cert-manager-trust-manager-rhel9:v0.4.0@sha256:prevtrust
---
schema: olm.bundle
name: cert-manager-operator.v1.19.3
image: {reg}/cert-manager-operator-bundle@sha256:newbundle
relatedImages:
- name: operator
  image: {reg}/cert-manager-operator-rhel9:v1.19.3@sha256:newop
- name: jetstack
  image: {reg}/jetstack-cert-manager-rhel9:v1.19.6-2@sha256:newjs
- name: acmesolver
  image: {reg}/jetstack-cert-manager-acmesolver-rhel9:v1.19.6-2@sha256:newacme
- name: istio-csr
  image: {reg}/cert-manager-istio-csr-rhel9:v0.16.0-1@sha256:newicsr
- name: trust-manager
  image: {reg}/cert-manager-trust-manager-rhel9:v0.4.0@sha256:newtrust
"""


def test_resolve_stage_images(state_file, monkeypatch):
    monkeypatch.setattr(qe_inputs, "_extract_fbc_catalog", lambda img: _fake_fbc_catalog())
    monkeypatch.setattr(qe_inputs, "_stage_sanity_check", lambda imgs: [])
    monkeypatch.setattr(
        qe_inputs,
        "_load",
        lambda v: {
            "versions": {
                "cert-manager-operator": {"current": "v1.19.2", "new": "v1.19.3"},
            },
            "qe": {
                "channel": "stable-v1.19",
                "clusters": [
                    {
                        "ocp_version": "4.18",
                        "platform": "aws",
                        "staged_index_image": "quay.io/art-fbc@sha256:idx418",
                        "kubeconfig": "/tmp/kc-4.18",
                    },
                    {
                        "ocp_version": "4.22",
                        "platform": "gcp",
                        "staged_index_image": "quay.io/art-fbc@sha256:idx422",
                        "kubeconfig": "/tmp/kc-4.22",
                    },
                ],
            },
        },
    )

    r = qe_inputs.resolve_stage_images("1.19.3")
    assert r["previous_version"] == "1.19.2"
    assert r["bundle_digest"] == "sha256:newbundle"
    assert r["source_index"] == "quay.io/art-fbc@sha256:idx418"
    assert r["warnings"] == []

    by = {c["name"]: (c["from_image"], c["to_image"]) for c in r["components"]}
    stage = "registry.stage.redhat.io/cert-manager"
    prod = "registry.redhat.io/cert-manager"
    assert by["cert-manager-operator"] == (
        f"{prod}/cert-manager-operator-rhel9@sha256:prevop",
        f"{stage}/cert-manager-operator-rhel9@sha256:newop",
    )
    assert by["jetstack-cert-manager"][1] == (
        f"{stage}/jetstack-cert-manager-rhel9@sha256:newjs"
    )
    assert by["cert-manager-trust-manager"][1] == (
        f"{stage}/cert-manager-trust-manager-rhel9@sha256:newtrust"
    )


def test_resolve_stage_images_uses_form_index_list(state_file, monkeypatch):
    calls = []

    def fake_extract(img):
        calls.append(img)
        return _fake_fbc_catalog()

    monkeypatch.setattr(qe_inputs, "_extract_fbc_catalog", fake_extract)
    monkeypatch.setattr(qe_inputs, "_stage_sanity_check", lambda imgs: [])
    monkeypatch.setattr(
        qe_inputs,
        "_load",
        lambda v: {"versions": {"cert-manager-operator": {"new": "v1.19.3"}}},
    )

    r = qe_inputs.resolve_stage_images(
        "1.19.3",
        [{"ocp": "4.18", "image": "quay.io/art-fbc@sha256:pasted"}, {"ocp": "4.19", "image": ""}],
    )
    # First non-empty pasted index is the one extracted.
    assert calls == ["quay.io/art-fbc@sha256:pasted"]
    assert r["source_index"] == "quay.io/art-fbc@sha256:pasted"


def test_save_qe_inputs_preserves_cluster_platform_kubeconfig(state_file, monkeypatch):
    state = {
        "versions": {"cert-manager-operator": {"current": "v1.18.1", "new": "v1.18.2"}},
        "catalog_versions": ["v4.18"],
        "qe": {
            "channel": "stable-v1.18",
            "clusters": [
                {
                    "ocp_version": "4.18",
                    "platform": "aws",
                    "staged_index_image": "quay.io/old@sha256:old",
                    "kubeconfig": "/tmp/kc-aws",
                },
            ],
        },
    }
    monkeypatch.setattr(qe_inputs, "_load", lambda v: state)
    d = qe_inputs.derive_qe_inputs("1.18.2")
    d["index_images"][0]["image"] = "quay.io/new@sha256:new"
    qe_inputs.save_qe_inputs("1.18.2", d)

    again = qe_inputs.derive_qe_inputs("1.18.2")
    row = again["index_images"][0]
    assert row["image"] == "quay.io/new@sha256:new"
    assert row["platform"] == "aws"
    assert row["kubeconfig"] == "/tmp/kc-aws"
