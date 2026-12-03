"""Tests for the z-stream guards in the pipeline and release-state rendering.

src.services.zstream_pipeline / release_state import FastAPI/SQLAlchemy
helpers; those modules are imported normally when available and the tests
are skipped otherwise.
"""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

pipeline = pytest.importorskip("src.services.zstream_pipeline")


class TestZstreamTarget:
    def test_same_line_target_kept(self):
        assert pipeline.zstream_target(
            {"name": "cert-manager", "current": "1.18.6", "latest": "1.18.7"}
        ) == ("1.18.7", "1.18.6")

    def test_other_minor_dropped(self):
        """Even if a buggy/old check returns 1.21.3 it must not reach the run."""
        assert pipeline.zstream_target(
            {"name": "cert-manager", "current": "1.18.6", "latest": "1.21.3"}
        ) == ("", "1.18.6")

    def test_unreadable_current_drops_target(self):
        assert pipeline.zstream_target(
            {"name": "istio-csr", "current": "", "latest": "0.19.1"}
        ) == ("", "")

    def test_v_prefix_tolerated(self):
        assert pipeline.zstream_target(
            {"name": "istio-csr", "current": "v0.14.2", "latest": "v0.14.3"}
        ) == ("0.14.3", "0.14.2")


class TestKeepOnLine:
    def test_new_target_wins(self):
        assert pipeline._keep_on_line("1.18.7", "1.21.3", "1.18.6") == "1.18.7"

    def test_stale_y_stream_value_cleared(self):
        """A run polluted by the old check (1.21.3 on a 1.18 branch) is cleaned."""
        assert pipeline._keep_on_line("", "1.21.3", "1.18.6") == ""

    def test_same_line_existing_kept(self):
        assert pipeline._keep_on_line("", "1.18.6", "1.18.6") == "1.18.6"

    def test_unknown_current_keeps_existing(self):
        assert pipeline._keep_on_line("", "1.18.6", "") == "1.18.6"


class TestUnlock:
    def _stage(self, key, sub, order, status):
        return SimpleNamespace(stage_key=key, sub_key=sub, order=order, status=status)

    def test_pr_not_blocked_by_optional_sync_deps(self):
        stages = [
            self._stage("create_tracker", "", 10, "completed"),
            self._stage("cve_selection", "", 20, "completed"),
            self._stage("release_yaml", "", 30, "completed"),
            self._stage("version_bump", "sync_deps_cert-manager", 40, "not_started"),
            self._stage("version_bump", "sync_deps_istio-csr", 41, "not_started"),
            self._stage("version_bump", "pr", 42, "not_started"),
            self._stage("art_prep", "art_files", 50, "not_started"),
        ]
        assert pipeline.is_unlocked(stages[5], stages) is True
        # ART prep still waits for the PR step itself.
        assert pipeline.is_unlocked(stages[6], stages) is False
        stages[5].status = "completed"
        assert pipeline.is_unlocked(stages[6], stages) is True


class TestRebasePrWiring:
    def _run(self, **kw):
        base = dict(
            version="1.20.2", branch_name="cert-manager-1.20", jira_key="CM-1541",
            upstream_version="1.20.5", previous_upstream_version="1.20.4",
            istio_csr_version="0.17.0", previous_istio_csr_version="0.17.0",
        )
        base.update(kw)
        return SimpleNamespace(**base)

    def test_operand_branch(self):
        assert pipeline.operand_branch(self._run()) == "release-1.20"
        assert pipeline.operand_branch(self._run(branch_name="")) == "release-1.20"

    def test_rebase_target_same_line_only(self):
        assert pipeline.rebase_target(self._run(), "cert-manager") == "1.20.5"
        assert pipeline.rebase_target(self._run(), "istio-csr") == ""  # unchanged
        assert pipeline.rebase_target(
            self._run(upstream_version="1.21.3"), "cert-manager") == ""  # other minor
        assert pipeline.rebase_target(
            self._run(previous_upstream_version=""), "cert-manager") == ""  # unknown pin

    def test_stage_rows_include_pr_actions(self):
        rows = pipeline.stage_rows_for_new_run("r1")
        subs = {(r.stage_key, r.sub_key) for r in rows}
        assert ("rebase_check", "pr_cert-manager") in subs
        assert ("rebase_check", "pr_istio-csr") in subs
        sdef = pipeline.STAGE_BY_KEY["rebase_check"]
        assert pipeline.script_key_for(sdef, "pr_cert-manager") == "rebase_pr"
        assert pipeline.script_key_for(sdef, "") == "rebase_check"
        assert pipeline.stage_title(sdef, "pr_cert-manager") == "Rebase PR · cert-manager"

    def test_pr_actions_never_block_pipeline(self):
        rows = pipeline.stage_rows_for_new_run("r1")
        tracker = next(r for r in rows if r.stage_key == "cve_selection")
        assert pipeline.is_unlocked(tracker, rows) is True  # only create_tracker before it

    def test_build_args(self, monkeypatch):
        from src.core import config as cfgmod
        settings = cfgmod.AppConfig.model_validate({"zstream": {
            "safe_mode": True, "fork_remote": "fork",
            "repo_dirs": {"jetstack-cert-manager": "/src/jcm"},
        }})
        monkeypatch.setattr(cfgmod, "get_settings", lambda: settings)
        stage = SimpleNamespace(stage_key="rebase_check", sub_key="pr_cert-manager")
        args = pipeline.build_script_args(self._run(), stage)
        assert args == [
            "--component", "cert-manager", "--to", "v1.20.5", "--repo-dir", "/src/jcm",
            "--base-branch", "release-1.20", "--jira", "CM-1541",
            "--operator-version", "1.20.2", "--push-remote", "fork", "--dry-run",
        ]
        settings.zstream.safe_mode = False
        assert "--dry-run" not in pipeline.build_script_args(self._run(), stage)

    def test_check_args_unchanged(self, monkeypatch):
        stage = SimpleNamespace(stage_key="rebase_check", sub_key="")
        args = pipeline.build_script_args(self._run(), stage)
        assert args[0] == "--config" and "--branch" in args


class TestSyncOperandDepsWiring:
    """CM-1543 follow-up: sync-operand-deps.sh bridges Step 0's operand rebase
    and the version bump's PR (bump-operator-version.sh never touches
    go.mod/go.sum/vendor)."""

    def _run(self, **kw):
        base = dict(
            version="1.20.2", branch_name="cert-manager-1.20", jira_key="CM-1541",
            upstream_version="1.20.5", previous_upstream_version="1.20.4",
            istio_csr_version="0.17.0", previous_istio_csr_version="0.17.0",
        )
        base.update(kw)
        return SimpleNamespace(**base)

    def test_stage_rows_include_sync_deps_sub_stages(self):
        rows = pipeline.stage_rows_for_new_run("r1")
        subs = {(r.stage_key, r.sub_key) for r in rows}
        assert ("version_bump", "sync_deps_cert-manager") in subs
        assert ("version_bump", "sync_deps_istio-csr") in subs
        # The retired rebase_automation.sh dry-run/apply steps stay gone.
        assert ("version_bump", "dry_run") not in subs
        assert ("version_bump", "apply") not in subs
        sdef = pipeline.STAGE_BY_KEY["version_bump"]
        assert pipeline.script_key_for(sdef, "sync_deps_cert-manager") == "sync_operand_deps"
        assert pipeline.stage_title(sdef, "sync_deps_cert-manager") == "Sync deps · cert-manager"

    def test_sync_deps_never_blocks_the_pr_step(self):
        assert ("version_bump", "sync_deps_cert-manager") in pipeline.OPTIONAL_SUB_STAGES
        assert ("version_bump", "sync_deps_istio-csr") in pipeline.OPTIONAL_SUB_STAGES
        rows = pipeline.stage_rows_for_new_run("r1")
        # Complete every required stage before version_bump; leave both sync
        # sub-stages not_started to prove they do not gate the PR step.
        for r in rows:
            if r.order < pipeline.STAGE_BY_KEY["version_bump"].order * 10:
                r.status = "completed"
        pr = next(r for r in rows if r.stage_key == "version_bump" and r.sub_key == "pr")
        assert pipeline.is_unlocked(pr, rows) is True

    def test_build_args(self, monkeypatch):
        from src.core import config as cfgmod
        settings = cfgmod.AppConfig.model_validate({"zstream": {
            "safe_mode": True, "fork_remote": "fork",
            "repo_dirs": {"cert-manager-operator": "/src/cmo"},
        }})
        monkeypatch.setattr(cfgmod, "get_settings", lambda: settings)
        stage = SimpleNamespace(stage_key="version_bump", sub_key="sync_deps_cert-manager")
        args = pipeline.build_script_args(self._run(), stage)
        assert args == [
            "--component", "cert-manager", "--to", "v1.20.5", "--repo-dir", "/src/cmo",
            "--operator-branch", "cert-manager-1.20", "--jira", "CM-1541",
            "--push-remote", "fork", "--dry-run",
        ]
        settings.zstream.safe_mode = False
        assert "--dry-run" not in pipeline.build_script_args(self._run(), stage)

    def test_build_args_no_target_omits_to(self, monkeypatch):
        """istio-csr unchanged in this run -> no --to, but the flag set stays valid."""
        from src.core import config as cfgmod
        monkeypatch.setattr(cfgmod, "get_settings", lambda: cfgmod.AppConfig())
        stage = SimpleNamespace(stage_key="version_bump", sub_key="sync_deps_istio-csr")
        args = pipeline.build_script_args(self._run(), stage)
        assert "--to" not in args
        assert args[:2] == ["--component", "istio-csr"]


class TestRenderState:
    def _run(self, **kw):
        base = dict(
            version="1.18.3", previous_version="1.18.2", branch_name="cert-manager-1.18",
            channel="stable-v1.18", jira_key="CM-1", upstream_version="1.18.6",
            previous_upstream_version="1.18.6", istio_csr_version="0.14.2",
            previous_istio_csr_version="0.14.2",
            ocp_versions_json=json.dumps(["4.17", "4.18"]),
            selected_cve_ids_json=json.dumps(["CVE-2026-1"]),
        )
        base.update(kw)
        return SimpleNamespace(**base)

    def test_go_version_from_config_not_hardcoded(self, monkeypatch):
        rs = pytest.importorskip("src.services.release_state")
        yaml = pytest.importorskip("yaml")
        from src.core import config as cfgmod
        settings = cfgmod.AppConfig.model_validate(
            {"zstream": {"go_versions": {"cert-manager-1.20": "1.26"}}})
        monkeypatch.setattr(rs, "get_settings", lambda: settings)
        d = yaml.safe_load(rs.render_state(self._run(branch_name="cert-manager-1.20", version="1.20.2")))
        assert (d["go_version"], d["go_builder"]) == ("1.26", "rhel_9.4_golang_1.26")
        d = yaml.safe_load(rs.render_state(self._run()))  # 1.18 not configured
        assert (d["go_version"], d["go_builder"]) == ("TODO", "TODO")

    def test_default_workspace_is_in_repo(self):
        from pathlib import Path
        from src.core import config as cfgmod
        assert cfgmod.ZStreamConfig().scripts_repo_path == "automation"
        root = Path(__file__).resolve().parents[1] / "automation"
        for rel in ("scripts/art/rebase-operand.sh", "scripts/art/bump-operator-version.sh",
                    "scripts/validate-release-state.sh", "schema/release-state.schema.yaml"):
            assert (root / rel).is_file(), rel

    def test_cves_have_type(self):
        rs = pytest.importorskip("src.services.release_state")
        yaml = pytest.importorskip("yaml")
        data = yaml.safe_load(rs.render_state(self._run()))
        assert data["cves_to_fix"] == [{"id": "CVE-2026-1", "type": "direct_bump"}]
        assert data["versions"]["cert-manager-istio-csr"] == {"current": "0.14.2", "new": "0.14.2"}
        assert data["versions"]["cert-manager-operator"] == {"current": "v1.18.2", "new": "v1.18.3"}


class TestReportAndPlanFiltering:
    """CM-1543 follow-up: Release Plan / Report follow the branch dropdown."""

    def test_generate_report_is_pure_function(self):
        rg = pytest.importorskip("src.services.report_generator")
        assert callable(rg.generate_report)
        import inspect
        params = inspect.signature(rg.generate_report).parameters
        assert "branch_names" in params

    def test_cell_escapes_markdown_table_hazards(self):
        rg = pytest.importorskip("src.services.report_generator")
        assert rg._cell("a | b") == "a \\| b"
        assert rg._cell("line1\nline2") == "line1 line2"
        assert rg._cell("") == "-"
        assert rg._cell(None) == "-"

    def test_plan_endpoint_accepts_branches_param(self):
        plan_mod = pytest.importorskip("src.api.v1.plan")
        assert plan_mod._branch_list("a, b ,c") == ["a", "b", "c"]
        assert plan_mod._branch_list(None) == []
        assert plan_mod._branch_list("") == []


class TestResetAndDelete:
    def _run(self, **kw):
        base = dict(
            id="r1", version="1.18.2", upstream_version="1.20.5",
            previous_upstream_version="1.20.4", istio_csr_version="0.17.0",
            previous_istio_csr_version="0.17.0", selected_cve_ids_json='["CVE-1"]',
            cve_jql="x", chaibot_prompt="y", release_yaml_text="z",
            cve_recheck_pending=True, status="in_progress",
        )
        base.update(kw)
        return SimpleNamespace(**base)

    @pytest.mark.asyncio
    async def test_reset_keep_versions(self, monkeypatch):
        db = AsyncMock()
        run = self._run()
        monkeypatch.setattr(pipeline, "stage_rows_for_new_run", lambda rid: [])
        await pipeline.reset_run(db, run, keep_versions=True)
        assert run.status == "in_progress"
        assert run.cve_recheck_pending is False
        assert run.upstream_version == "1.20.5"  # kept
        assert run.selected_cve_ids_json == '["CVE-1"]'  # kept
        db.commit.assert_awaited()

    @pytest.mark.asyncio
    async def test_reset_clear_everything(self, monkeypatch):
        db = AsyncMock()
        run = self._run()
        monkeypatch.setattr(pipeline, "stage_rows_for_new_run", lambda rid: [])
        await pipeline.reset_run(db, run, keep_versions=False)
        assert run.upstream_version == ""
        assert run.previous_upstream_version == ""
        assert run.istio_csr_version == ""
        assert run.selected_cve_ids_json == "[]"
        assert run.cve_jql == ""
        assert run.chaibot_prompt == ""
        assert run.release_yaml_text == ""

    @pytest.mark.asyncio
    async def test_delete_run(self):
        db = AsyncMock()
        run = self._run()
        await pipeline.delete_run(db, run)
        db.delete.assert_awaited_with(run)
        db.commit.assert_awaited()


class TestDeriveDefaults:
    """A partial version typed into the form must never pin a bogus branch."""

    def test_partial_version_derives_no_line_fields(self):
        # Typing "1." mid-keystroke must not produce cert-manager-1. /
        # stable-v1. — that garbage used to stick on the created run and
        # made the rebase check query a branch that does not exist (404).
        for partial in ("1", "1.", "v1.", "abc", ""):
            out = pipeline.derive_defaults(partial)
            assert "branch_name" not in out, partial
            assert "channel" not in out, partial

    def test_minor_only_version_still_derives_the_line(self):
        # "1.18." / "1.1" carry a real X.Y minor, so the line fields are
        # valid even though the patch is still being typed.
        assert pipeline.derive_defaults("1.18.")["branch_name"] == "cert-manager-1.18"
        assert pipeline.derive_defaults("1.1")["channel"] == "stable-v1.1"

    def test_complete_version_derives_line_fields(self):
        out = pipeline.derive_defaults("1.19.2")
        assert out["branch_name"] == "cert-manager-1.19"
        assert out["channel"] == "stable-v1.19"
        assert out["previous_version"] == "1.19.1"
        assert out["replaces_csv"] == "cert-manager-operator.v1.19.1"

    def test_explicit_branch_is_kept(self):
        out = pipeline.derive_defaults("1.19.2", "cert-manager-1.19")
        assert out["branch_name"] == "cert-manager-1.19"

