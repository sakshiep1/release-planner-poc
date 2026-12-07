"""Tests for the CVE analyzer orchestrator with mocked dependencies."""
from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

from src.services.cve_analyzer import (
    _run_govulncheck_for_cves,
    _parse_govulncheck_json,
)


class TestParseGovulncheckJson:
    """Test the raw_decode-based parser handles real govulncheck output."""

    def test_parses_pretty_printed_json(self):
        """govulncheck -json outputs multi-line pretty-printed objects, not NDJSON."""
        raw = """{
  "config": {
    "scanner_name": "govulncheck",
    "scanner_version": "v1.7.0"
  }
}
{
  "osv": {
    "id": "GO-2024-1234",
    "aliases": ["CVE-2024-12345"]
  }
}
{
  "osv": {
    "id": "GO-2024-5678",
    "aliases": ["CVE-2024-67890", "GHSA-xxxx"]
  }
}
{
  "finding": {
    "osv": "GO-2024-1234"
  }
}"""
        objects = _parse_govulncheck_json(raw)
        assert len(objects) == 4
        assert objects[0]["config"]["scanner_name"] == "govulncheck"
        assert objects[1]["osv"]["aliases"] == ["CVE-2024-12345"]
        assert objects[2]["osv"]["aliases"] == ["CVE-2024-67890", "GHSA-xxxx"]
        assert objects[3]["finding"]["osv"] == "GO-2024-1234"

    def test_handles_empty_input(self):
        assert _parse_govulncheck_json("") == []
        assert _parse_govulncheck_json("   \n  \n") == []

    def test_handles_ndjson_format_too(self):
        """Backwards compatible with single-line NDJSON format."""
        raw = '{"osv": {"id": "GO-1", "aliases": ["CVE-2024-111"]}}\n{"osv": {"id": "GO-2", "aliases": ["CVE-2024-222"]}}'
        objects = _parse_govulncheck_json(raw)
        assert len(objects) == 2

    def test_skips_non_dict_values(self):
        raw = '"just a string"\n42\n{"osv": {"id": "GO-1", "aliases": ["CVE-2024-111"]}}'
        objects = _parse_govulncheck_json(raw)
        assert len(objects) == 1
        assert objects[0]["osv"]["id"] == "GO-1"


class TestRunGovulncheckForCves:
    def test_parses_cve_ids_from_output(self):
        # Use pretty-printed JSON matching real govulncheck output
        osv_output = json.dumps({"osv": {"id": "GO-2026-5026", "aliases": ["CVE-2026-39821", "GHSA-w2q5"]}}, indent=2) + "\n" + \
            json.dumps({"osv": {"id": "GO-2026-5100", "aliases": ["CVE-2026-46597"]}}, indent=2) + "\n" + \
            json.dumps({"finding": {"osv": "GO-2026-5026"}}, indent=2)

        async def _test():
            with patch("asyncio.create_subprocess_exec") as mock_exec:
                proc = AsyncMock()
                proc.communicate.return_value = (osv_output.encode(), b"")
                proc.returncode = 0
                mock_exec.return_value = proc

                cves = await _run_govulncheck_for_cves("/fake/repo")
                assert "CVE-2026-39821" in cves
                assert "CVE-2026-46597" in cves
                assert len(cves) == 2

        asyncio.run(_test())

    def test_handles_govulncheck_not_found(self):
        async def _test():
            with patch("asyncio.create_subprocess_exec", side_effect=FileNotFoundError("govulncheck")):
                cves = await _run_govulncheck_for_cves("/fake/repo")
                assert cves == []

        asyncio.run(_test())

    def test_handles_timeout(self):
        async def _test():
            with patch("asyncio.create_subprocess_exec") as mock_exec:
                proc = AsyncMock()
                proc.communicate.side_effect = asyncio.TimeoutError()
                mock_exec.return_value = proc

                cves = await _run_govulncheck_for_cves("/fake/repo", timeout_s=1)
                assert cves == []

        asyncio.run(_test())


class TestPostScanPipeline:
    """analyze_all_branches is Jira-only: discovery per branch, then classify+estimate."""

    def test_analyze_all_branches_runs_jira_discovery_per_branch(self):
        async def _test():
            mock_db = AsyncMock()

            with patch("src.services.cve_analyzer.get_releases_config") as mock_cfg, \
                 patch("src.services.fix_classifier.classify_all", new_callable=AsyncMock) as mock_classify, \
                 patch("src.services.effort_estimator.estimate_all", new_callable=AsyncMock) as mock_estimate, \
                 patch("src.services.cve_analyzer.sse_broker.publish", new_callable=AsyncMock), \
                 patch("src.services.jira_discovery._get_jira_credentials",
                       return_value=("https://jira", "token", "user@example.com")), \
                 patch("src.services.cve_analyzer.discover_from_jira", new_callable=AsyncMock) as mock_discover:

                branch_cfg = MagicMock()
                branch_cfg.name = "cert-manager-1.18"
                mock_cfg.return_value.active_branches = [branch_cfg]
                mock_cfg.return_value.jira.enabled = True

                mock_discover.return_value = MagicMock(cves_found=0, status="completed")

                branch = MagicMock()
                branch.id = "br-1"
                branch.name = "cert-manager-1.18"
                mock_result = MagicMock()
                mock_result.scalar_one_or_none.return_value = branch
                mock_db.execute.return_value = mock_result

                from src.services.cve_analyzer import analyze_all_branches
                results = await analyze_all_branches(mock_db, skip_analysis=True)

                assert len(results) == 1
                mock_discover.assert_awaited_once()
                mock_classify.assert_awaited_once_with(mock_db)
                mock_estimate.assert_awaited_once_with(mock_db)

        asyncio.run(_test())

    def test_branch_filter_resolves_from_db_not_releases_yaml(self):
        """A branch discovered on the operator repo (not in releases.yaml)
        must still be analyzable — the filter resolves from the DB."""
        async def _test():
            mock_db = AsyncMock()

            branch = MagicMock()
            branch.id = "br-21"
            branch.name = "cert-manager-1.21"
            branch.active = True

            scalars = MagicMock()
            scalars.all.return_value = [branch]
            mock_result = MagicMock()
            mock_result.scalars.return_value = scalars
            mock_db.execute.return_value = mock_result

            with patch("src.services.cve_analyzer.get_releases_config") as mock_cfg,                  patch("src.services.fix_classifier.classify_all", new_callable=AsyncMock),                  patch("src.services.effort_estimator.estimate_all", new_callable=AsyncMock),                  patch("src.services.cve_analyzer.sse_broker.publish", new_callable=AsyncMock) as mock_publish,                  patch("src.services.jira_discovery._get_jira_credentials",
                       return_value=("https://jira", "token", "user@example.com")),                  patch("src.services.cve_analyzer.discover_from_jira", new_callable=AsyncMock) as mock_discover:

                # releases.yaml only knows 1.18 — NOT 1.21
                branch_cfg = MagicMock()
                branch_cfg.name = "cert-manager-1.18"
                mock_cfg.return_value.active_branches = [branch_cfg]
                mock_cfg.return_value.jira.enabled = True

                mock_discover.return_value = MagicMock(cves_found=3, status="completed")

                from src.services.cve_analyzer import analyze_all_branches
                results = await analyze_all_branches(
                    mock_db, branch_filter=["cert-manager-1.21"]
                )

                assert len(results) == 1
                mock_discover.assert_awaited_once()
                # the completion event must always be published
                last = mock_publish.await_args_list[-1]
                assert last.args[0] == "scan_progress"
                assert last.args[1]["status"] == "all_completed"
                assert last.args[1]["branches_scanned"] == 1

        asyncio.run(_test())

    def test_all_completed_published_when_no_branch_matches(self):
        """No matching branch: return [] but still publish all_completed,
        otherwise the dashboard's Analyze button stays stuck."""
        async def _test():
            mock_db = AsyncMock()

            scalars = MagicMock()
            scalars.all.return_value = []
            mock_result = MagicMock()
            mock_result.scalars.return_value = scalars
            mock_db.execute.return_value = mock_result

            with patch("src.services.cve_analyzer.get_releases_config") as mock_cfg,                  patch("src.services.cve_analyzer.sse_broker.publish", new_callable=AsyncMock) as mock_publish,                  patch("src.services.jira_discovery._get_jira_credentials",
                       return_value=("https://jira", "token", "user@example.com")),                  patch("src.services.cve_analyzer.discover_from_jira", new_callable=AsyncMock) as mock_discover:

                mock_cfg.return_value.active_branches = []
                mock_cfg.return_value.jira.enabled = True

                from src.services.cve_analyzer import analyze_all_branches
                results = await analyze_all_branches(
                    mock_db, branch_filter=["cert-manager-9.99"]
                )

                assert results == []
                mock_discover.assert_not_awaited()
                last = mock_publish.await_args_list[-1]
                assert last.args[0] == "scan_progress"
                assert last.args[1]["status"] == "all_completed"
                assert last.args[1]["branches_scanned"] == 0

        asyncio.run(_test())

    def test_analyze_all_branches_requires_jira_credentials(self):
        async def _test():
            mock_db = AsyncMock()

            with patch("src.services.cve_analyzer.get_releases_config") as mock_cfg, \
                 patch("src.services.jira_discovery._get_jira_credentials",
                       return_value=("", "", "")), \
                 patch("src.services.cve_analyzer.discover_from_jira", new_callable=AsyncMock) as mock_discover:

                mock_cfg.return_value.active_branches = []
                mock_cfg.return_value.jira.enabled = True

                from src.services.cve_analyzer import analyze_all_branches
                results = await analyze_all_branches(mock_db)

                assert results == []
                mock_discover.assert_not_awaited()

        asyncio.run(_test())
