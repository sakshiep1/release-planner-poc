"""Behavioral tests for verify-staged-release.sh (repurposed ART-path verify).

Runs the real bash script against a fabricated RELEASE_REPO with fake
`opm`/`skopeo`/`trivy` shims on PATH, asserting the WARN/FAIL contract:

- FBC agreement (bundle digest + channel head) -> PASS, exit 0
- FBC referencing a different bundle digest   -> FAIL, exit 1, precise message
- FBC unreachable (opm render fails)          -> WARN + skip, exit 0
- missing synthesized channel entry           -> WARN (demoted), exit 0
- no --fbc-index-image given                  -> WARN + skip, exit 0
"""
import os
import subprocess
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT_ROOT / "automation" / "scripts" / "art" / "verify-staged-release.sh"

VERSION = "1.19.3"
BUNDLE_DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64

BUNDLE_YAML = f"""\
schema: olm.bundle
image: registry.stage.redhat.io/cert-manager/cert-manager-operator-bundle@{BUNDLE_DIGEST}
name: cert-manager-operator.v{VERSION}
properties:
- type: olm.package
  value:
    packageName: cert-manager-operator
    version: {VERSION}
relatedImages:
- name: cert-manager-operator-rhel9
  image: registry.redhat.io/cert-manager/cert-manager-operator-rhel9@sha256:{'c' * 64}
- name: cert-manager-istio-csr-rhel9
  image: registry.redhat.io/cert-manager/cert-manager-istio-csr-rhel9@sha256:{'d' * 64}
"""

CHANNEL_WITH_ENTRY = f"""\
schema: olm.channel
name: stable-v1.19
entries:
- name: cert-manager-operator.v1.19.2
- name: cert-manager-operator.v{VERSION}
  replaces: cert-manager-operator.v1.19.2
"""

CHANNEL_WITHOUT_ENTRY = """\
schema: olm.channel
name: stable-v1.19
entries:
- name: cert-manager-operator.v1.19.2
"""

CONF = f"""\
CERT_MANAGER_OPERATOR_IMAGE=registry.redhat.io/cert-manager/cert-manager-operator-rhel9@sha256:{'c' * 64}
CERT_MANAGER_ISTIOCSR_IMAGE=registry.redhat.io/cert-manager/cert-manager-istio-csr-rhel9@sha256:{'d' * 64}
"""

FBC_AGREEING = f"""\
schema: olm.bundle
image: registry.stage.redhat.io/cert-manager/cert-manager-operator-bundle@{BUNDLE_DIGEST}
schema: olm.channel
name: stable-v1.19
entries:
- name: cert-manager-operator.v1.19.2
- name: cert-manager-operator.v{VERSION}
  replaces: cert-manager-operator.v1.19.2
"""

FBC_DISAGREEING = f"""\
schema: olm.bundle
image: registry.stage.redhat.io/cert-manager/cert-manager-operator-bundle@{OTHER_DIGEST}
schema: olm.channel
name: stable-v1.19
entries:
- name: cert-manager-operator.v1.19.2
- name: cert-manager-operator.v{VERSION}
  replaces: cert-manager-operator.v1.19.2
"""

OPM_SHIM = """\
#!/usr/bin/env bash
if [[ "$1" == "render" ]]; then
    if [[ -n "${FBC_RENDER_FAIL:-}" ]]; then
        exit 1
    fi
    cat "${FBC_FILE:?}"
    exit 0
fi
if [[ "$1" == "validate" ]]; then
    exit 0
fi
exit 1
"""

SKOPEO_SHIM = """\
#!/usr/bin/env bash
# `skopeo inspect [--no-tags] docker://IMG` -> JSON with a version label.
# When SKOPEO_STAGE_ONLY=1, prod-registry lookups fail and only the stage
# registry answers (the pre-GA situation for staged bundles).
if [[ -n "${SKOPEO_STAGE_ONLY:-}" && "$3" == *"registry.redhat.io"* ]]; then
    exit 1
fi
echo '{"Labels": {"version": "v1.19.3"}}'
"""

TRIVY_SHIM = """\
#!/usr/bin/env bash
echo "fake trivy scan: clean"
"""


def _make_repo(tmp_path: Path, channel_yaml: str) -> Path:
    pkg = tmp_path / "repo" / "catalogs" / "v4.18" / "catalog" / "openshift-cert-manager-operator"
    pkg.mkdir(parents=True)
    (pkg / f"bundle-v{VERSION}.yaml").write_text(BUNDLE_YAML)
    (pkg / "channel.yaml").write_text(channel_yaml)
    (tmp_path / "repo" / "images_digest.conf").write_text(CONF)
    return tmp_path / "repo"


def _make_shims(tmp_path: Path) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, content in (
        ("opm", OPM_SHIM),
        ("skopeo", SKOPEO_SHIM),
        ("trivy", TRIVY_SHIM),
    ):
        shim = bin_dir / name
        shim.write_text(content)
        shim.chmod(0o755)
    return bin_dir


def _run(repo: Path, bin_dir: Path, extra_env: dict, report: Path,
         extra_args: list[str] | None = None) -> tuple[int, str]:
    env = os.environ.copy()
    env.update(
        PATH=f"{bin_dir}:{env['PATH']}",
        RELEASE_REPO=str(repo),
    )
    env.update(extra_env)
    args = [
        "bash", str(SCRIPT),
        "--version", VERSION,
        "--channel", "stable-v1.19",
        "--catalogs", "v4.18",
        "--bundle-digest", BUNDLE_DIGEST,
        "--images-digest-conf", str(repo / "images_digest.conf"),
        "--report-file", str(report),
    ] + (extra_args or [])
    proc = subprocess.run(args, env=env, capture_output=True, text=True, timeout=120)
    return proc.returncode, proc.stdout + proc.stderr


def test_fbc_agreement_passes(tmp_path):
    repo = _make_repo(tmp_path, CHANNEL_WITH_ENTRY)
    fbc = tmp_path / "fbc.yaml"
    fbc.write_text(FBC_AGREEING)
    bin_dir = _make_shims(tmp_path)
    report = tmp_path / "report.md"

    rc, out = _run(repo, bin_dir, {"FBC_FILE": str(fbc)}, report,
                   ["--fbc-index-image", "quay.io/fake/fbc@sha256:1234"])

    assert rc == 0, out
    assert "FBC references the staged bundle digest" in out
    assert "FBC channel 'stable-v1.19' head is cert-manager-operator.v1.19.3" in out
    assert "VERIFICATION PASSED" in out


def test_fbc_digest_mismatch_fails(tmp_path):
    repo = _make_repo(tmp_path, CHANNEL_WITH_ENTRY)
    fbc = tmp_path / "fbc.yaml"
    fbc.write_text(FBC_DISAGREEING)
    bin_dir = _make_shims(tmp_path)
    report = tmp_path / "report.md"

    rc, out = _run(repo, bin_dir, {"FBC_FILE": str(fbc)}, report,
                   ["--fbc-index-image", "quay.io/fake/fbc@sha256:1234"])

    assert rc == 1, out
    assert "does NOT reference the staged bundle digest" in out
    assert "qe.bundle_digest is likely stale" in out
    assert "VERIFICATION FAILED" in out


def test_fbc_unreachable_warns_and_skips(tmp_path):
    repo = _make_repo(tmp_path, CHANNEL_WITH_ENTRY)
    fbc = tmp_path / "fbc.yaml"
    fbc.write_text(FBC_AGREEING)
    bin_dir = _make_shims(tmp_path)
    report = tmp_path / "report.md"

    rc, out = _run(
        repo, bin_dir,
        {"FBC_FILE": str(fbc), "FBC_RENDER_FAIL": "1"},
        report,
        ["--fbc-index-image", "quay.io/fake/fbc@sha256:1234"],
    )

    assert rc == 0, out
    assert "could not render FBC index" in out
    assert "VERIFICATION PASSED" in out


def test_missing_channel_entry_is_warning_not_failure(tmp_path):
    """The channel entry is synthesized by our own render pre-GA — a miss
    must WARN (demoted), not FAIL."""
    repo = _make_repo(tmp_path, CHANNEL_WITHOUT_ENTRY)
    fbc = tmp_path / "fbc.yaml"
    fbc.write_text(FBC_AGREEING)
    bin_dir = _make_shims(tmp_path)
    report = tmp_path / "report.md"

    rc, out = _run(repo, bin_dir, {"FBC_FILE": str(fbc)}, report,
                   ["--fbc-index-image", "quay.io/fake/fbc@sha256:1234"])

    assert rc == 0, out
    assert "NOT found in stable-v1.19 (rendered channel may be stale)" in out
    assert "VERIFICATION PASSED" in out


def test_no_fbc_index_warns_and_skips(tmp_path):
    """Without --fbc-index-image the FBC cross-check WARNs and skips — the
    standalone script keeps working exactly as before."""
    repo = _make_repo(tmp_path, CHANNEL_WITH_ENTRY)
    bin_dir = _make_shims(tmp_path)
    report = tmp_path / "report.md"

    rc, out = _run(repo, bin_dir, {}, report, ["--skip-image-checks"])

    assert rc == 0, out
    assert "no FBC index image" in out


def test_stage_registry_fallback_passes(tmp_path):
    """Pre-GA the staged bundle's prod-registry digests may only exist in the
    stage registry (QE clusters mirror prod->stage via IDMS). Accessible in
    the stage registry must be a PASS, not a FAIL."""
    repo = _make_repo(tmp_path, CHANNEL_WITH_ENTRY)
    fbc = tmp_path / "fbc.yaml"
    fbc.write_text(FBC_AGREEING)
    bin_dir = _make_shims(tmp_path)
    report = tmp_path / "report.md"

    rc, out = _run(
        repo, bin_dir,
        {"FBC_FILE": str(fbc), "SKOPEO_STAGE_ONLY": "1"},
        report,
        ["--fbc-index-image", "quay.io/fake/fbc@sha256:1234"],
    )

    assert rc == 0, out
    assert "image accessible in stage registry" in out
    assert "NOT accessible" not in out
    assert "VERIFICATION PASSED" in out


def test_read_qe_state_fbc_index_fallback(tmp_path):
    """STATE_FBC_INDEX: explicit qe.staged_index_image wins, else the first
    cluster's staged index (the ART FBC from the shipment MR)."""
    state = tmp_path / "state.yaml"
    state.write_text("""\
release: cm-1.19.3
versions:
  cert-manager-operator:
    new: 1.19.3
catalog_versions: [v4.18]
qe:
  channel: stable-v1.19
  bundle_digest: sha256:aaa
  clusters:
  - ocp_version: '4.18'
    staged_index_image: quay.io/art-fbc@sha256:idx418
    kubeconfig: /tmp/kc
  - ocp_version: '4.22'
    staged_index_image: quay.io/art-fbc@sha256:idx422
    kubeconfig: /tmp/kc2
""")
    proc = subprocess.run(
        ["python3", str(PROJECT_ROOT / "automation" / "scripts" / "art" / "read-qe-state.py"), str(state)],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert "STATE_FBC_INDEX=quay.io/art-fbc@sha256:idx418" in proc.stdout

    # Without clusters, the single-cluster fallback carries the explicit index.
    state.write_text("""\
release: cm-1.19.3
versions:
  cert-manager-operator:
    new: 1.19.3
catalog_versions: [v4.18]
qe:
  channel: stable-v1.19
  staged_index_image: quay.io/art-fbc@sha256:explicit
""")
    proc = subprocess.run(
        ["python3", str(PROJECT_ROOT / "automation" / "scripts" / "art" / "read-qe-state.py"), str(state)],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert "STATE_FBC_INDEX=quay.io/art-fbc@sha256:explicit" in proc.stdout


