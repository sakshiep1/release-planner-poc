"""QE upgrade/e2e sub-stage argument building and gating."""
from types import SimpleNamespace

import pytest

from src.services import zstream_pipeline as pipeline


def _run():
    return SimpleNamespace(version="1.19.3", channel="stable-v1.19")


def _state_text():
    return """\
release: cm-1.19.3
qe:
  channel: stable-v1.19
  bundle_digest: 'sha256:8fa2ad6d300259535313baf9c153a4ced2d0461e200fad84ea5227524f99636f'
  clusters:
  - ocp_version: '4.19'
    platform: ''
    staged_index_image: 'quay.io/art-fbc@sha256:idx419'
    kubeconfig: '/tmp/kc-419'
  - ocp_version: '4.18'
    platform: 'aws'
    staged_index_image: 'quay.io/art-fbc@sha256:idx418'
    kubeconfig: '/tmp/kc-418'
  - ocp_version: '4.22'
    platform: 'gcp'
    staged_index_image: 'quay.io/art-fbc@sha256:idx422'
    kubeconfig: '/tmp/kc-422'
"""


@pytest.fixture
def state_file(tmp_path, monkeypatch):
    """release-state.yaml readable + config pointing at a fake release repo."""
    from src.services import release_state

    (tmp_path / "releases").mkdir()
    monkeypatch.setattr(release_state, "automation_root", lambda: tmp_path)
    release_state.write_state("1.19.3", _state_text())

    fake_repo = tmp_path / "fake-release-repo"
    fake_repo.mkdir()

    class _Cfg:
        repo_dirs = {"cert-manager-operator-release": str(fake_repo)}
        safe_mode = True

    class _Settings:
        zstream = _Cfg()

    monkeypatch.setattr(
        "src.core.config.get_settings", lambda: _Settings(), raising=False
    )
    # _qe_cluster_args resolves the per-release worktree via script_runner's
    # automation_root; keep it consistent with the state dir above.
    from src.services import script_runner

    monkeypatch.setattr(script_runner, "automation_root", lambda: tmp_path)
    return tmp_path


def test_upgrade_args_use_rendered_worktree(state_file):
    args_first = pipeline._qe_cluster_args(_run(), "upgrade_first", "state")
    assert args_first[args_first.index("--ocp-version") + 1] == "4.18"
    assert args_first[args_first.index("--staged-index-image") + 1] == (
        "quay.io/art-fbc@sha256:idx418"
    )
    assert args_first[args_first.index("--kubeconfig") + 1] == "/tmp/kc-418"
    assert args_first[args_first.index("--channel") + 1] == "stable-v1.19"
    assert "--no-cleanup" in args_first
    # temp catalog worktree under the per-release folder — rendered by the
    # Verify step, the upgrade run only consumes it
    wt = args_first[args_first.index("--worktree-dir") + 1]
    assert wt.endswith("releases/cm-1.19.3/qe-catalog")
    assert args_first[args_first.index("--new-version") + 1] == "1.19.3"
    # the render moved to verify-release.sh, so no bundle-image/release-repo here
    assert "--bundle-image" not in args_first
    assert "--release-repo" not in args_first

    args_last = pipeline._qe_cluster_args(_run(), "upgrade_last", "state")
    assert args_last[args_last.index("--ocp-version") + 1] == "4.22"


def test_upgrade_args_do_not_need_bundle_digest(state_file):
    """The bundle digest is consumed by the Verify step (which renders the
    qe-catalog worktree); the upgrade run works without it in the state."""
    import yaml

    from src.services import release_state

    data = yaml.safe_load(_state_text())
    del data["qe"]["bundle_digest"]
    release_state.write_state("1.19.3", yaml.safe_dump(data))

    args_first = pipeline._qe_cluster_args(_run(), "upgrade_first", "state")
    assert args_first[args_first.index("--ocp-version") + 1] == "4.18"


def test_upgrade_args_rejects_missing_kubeconfig(state_file):
    # Blank the last cluster's kubeconfig, as when the user has not pasted it.
    import yaml

    from src.services import release_state

    data = yaml.safe_load(_state_text())
    data["qe"]["clusters"][2]["kubeconfig"] = ""
    release_state.write_state("1.19.3", yaml.safe_dump(data))

    with pytest.raises(ValueError, match="kubeconfig.*4.22"):
        pipeline._qe_cluster_args(_run(), "upgrade_last", "state")


def test_e2e_args_default_platforms(state_file):
    args_first = pipeline._qe_cluster_args(_run(), "e2e_first", "state")
    assert args_first[args_first.index("--platform") + 1] == "aws"
    assert args_first[args_first.index("--kubeconfig") + 1] == "/tmp/kc-418"

    args_last = pipeline._qe_cluster_args(_run(), "e2e_last", "state")
    assert args_last[args_last.index("--platform") + 1] == "gcp"


def _stage(order, status, sub="", stage_key="qe_validation"):
    return SimpleNamespace(
        stage_key=stage_key, sub_key=sub, order=order, status=status
    )


def test_qe_substages_always_unlocked():
    """QE sub-stages are always runnable (read-only, state-driven) — no matter
    what the earlier phases' tracker status is. The numbered order in the
    panel is advisory only."""
    stages = [
        _stage(10, "not_started", "", "rebase_check"),
        _stage(20, "not_started", "", "cve_selection"),
        _stage(70, "not_started", "", "art_stage_builds"),
        _stage(80, "not_started", "cve_compare"),
        _stage(81, "not_started", "verify"),
        _stage(82, "not_started", "upgrade_first"),
        _stage(83, "failed", "upgrade_last"),
        _stage(84, "not_started", "e2e_first"),
        _stage(85, "not_started", "e2e_last"),
    ]
    for s in stages:
        if s.stage_key == "qe_validation":
            assert pipeline.is_unlocked(s, stages) is True

    # Non-QE stages keep the strict earlier-stage gate.
    assert pipeline.is_unlocked(stages[0], stages) is True  # nothing before it
    assert pipeline.is_unlocked(stages[2], stages) is False  # blocked by 10/20

