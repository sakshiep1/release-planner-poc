"""Tests for the chai-bot comment selection (scripts/analyze_cve_comments.py).

Pure logic — no network. Author matching and latest-comment picking decide
which Jira comment becomes the CVE triage input: only comments from the
chai-bot service account count, and only the newest one is used.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

_SCRIPT = _SCRIPTS / "analyze_cve_comments.py"
_spec = importlib.util.spec_from_file_location("analyze_cve_comments", _SCRIPT)
analyze_cve_comments = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(analyze_cve_comments)

# The real (unpatched) resolver, for the config-precedence tests.
_real_chaibot_author = analyze_cve_comments._chaibot_author


@pytest.fixture(autouse=True)
def _pin_chaibot_author(monkeypatch):
    """Keep these tests hermetic: never depend on the local config.json value."""
    monkeypatch.setattr(
        analyze_cve_comments, "_chaibot_author", lambda: "ship-help-jira@redhat.com"
    )

CHAI = {"emailAddress": "ship-help-jira@redhat.com", "displayName": "Ship Help"}
HUMAN = {"emailAddress": "jdoe@redhat.com", "displayName": "Jane Doe"}


def _comment(author: dict, created: str, text: str) -> dict:
    """A Jira comment object: author bean, ISO created stamp, ADF body."""
    return {
        "author": author,
        "created": created,
        "body": {
            "type": "doc",
            "content": [
                {"type": "paragraph", "content": [{"type": "text", "text": text}]}
            ],
        },
    }


class TestAuthorMatches:
    def test_matches_email_case_insensitive(self):
        assert analyze_cve_comments._author_matches(
            {"emailAddress": "Ship-Help-Jira@redhat.com"}
        )

    def test_matches_account_id_when_email_hidden(self):
        # Jira Cloud often hides emailAddress; the identifier can arrive in
        # any of the user bean fields.
        assert analyze_cve_comments._author_matches(
            {"accountId": "ship-help-jira@redhat.com"}
        )

    def test_rejects_other_authors(self):
        assert not analyze_cve_comments._author_matches(HUMAN)

    def test_rejects_malformed_authors(self):
        assert not analyze_cve_comments._author_matches(None)
        assert not analyze_cve_comments._author_matches("ship-help-jira@redhat.com")
        assert not analyze_cve_comments._author_matches({})


class TestVulnerabilityJql:
    """Jira's `~` takes one operand — a list in parens matches nothing."""

    def test_cves_become_an_or_chain(self):
        jql = analyze_cve_comments._vulnerability_jql(["CVE-1", "CVE-2"])
        assert jql == (
            'issuetype = Vulnerability AND '
            '(summary ~ "CVE-1" OR summary ~ "CVE-2")'
        )

    def test_project_and_branch_filters(self):
        jql = analyze_cve_comments._vulnerability_jql(
            ["CVE-1"], branch="cert-manager-1.19", project="CM"
        )
        assert jql == (
            'project = "CM" AND issuetype = Vulnerability AND '
            '(summary ~ "CVE-1") AND summary ~ "cert-manager-1.19"'
        )

    def test_empty_project_searches_everything(self):
        jql = analyze_cve_comments._vulnerability_jql(["CVE-1"], project="")
        assert 'project =' not in jql


class TestChaibotAuthorSource:
    """The chai-bot account comes from config.json, env var overrides it."""

    def test_env_var_overrides_config(self, monkeypatch):
        monkeypatch.setenv("CHAIBOT_JIRA_AUTHOR", "bot@example.com")
        assert _real_chaibot_author() == "bot@example.com"

    def test_config_json_value_is_used(self, monkeypatch):
        import src.core.config as cfg

        class _Jira:
            chaibot_author = "configbot@redhat.com"

        class _Settings:
            jira = _Jira()

        monkeypatch.delenv("CHAIBOT_JIRA_AUTHOR", raising=False)
        monkeypatch.setattr(cfg, "get_settings", lambda: _Settings())
        assert _real_chaibot_author() == "configbot@redhat.com"

    def test_default_when_config_unavailable(self, monkeypatch):
        import src.core.config as cfg

        def _boom():
            raise RuntimeError("no config")

        monkeypatch.delenv("CHAIBOT_JIRA_AUTHOR", raising=False)
        monkeypatch.setattr(cfg, "get_settings", _boom)
        assert _real_chaibot_author() == analyze_cve_comments._DEFAULT_CHAIBOT_AUTHOR


class TestPickChaibotComment:
    def test_latest_chaibot_comment_wins(self):
        comments = [
            _comment(HUMAN, "2026-11-01T10:00:00.000+0000", "human note"),
            _comment(CHAI, "2026-11-02T10:00:00.000+0000", "old verdict: needs-review"),
            _comment(CHAI, "2026-11-20T10:00:00.000+0000", "new verdict: version-bump"),
        ]
        picked = analyze_cve_comments._pick_chaibot_comment(comments)
        assert picked is not None
        assert "new verdict: version-bump" in picked
        assert "old verdict" not in picked
        assert "human note" not in picked
        assert "2026-11-20" in picked  # posted date noted for the LLM

    def test_out_of_order_created_still_picks_latest(self):
        comments = [
            _comment(CHAI, "2026-12-01T09:00:00.000+0000", "newest"),
            _comment(CHAI, "2026-11-01T09:00:00.000+0000", "oldest"),
        ]
        picked = analyze_cve_comments._pick_chaibot_comment(comments)
        assert picked is not None
        assert "newest" in picked
        assert "oldest" not in picked

    def test_label_note_newer_than_analysis_is_skipped(self):
        # Real chai-bot shape: the analysis lands first, then seconds later
        # a "Labels added [ai-cve-analyzed] ... via Chai Bot" bookkeeping
        # note from the same account. The analysis must win.
        comments = [
            _comment(CHAI, "2026-11-25T12:43:41.793+0000",
                     "CVE-2026-56854 — cert-manager 1.20 main image\n"
                     "Disposition: Fixed in the published 1.20.1 main-image builds."),
            _comment(CHAI, "2026-11-25T12:43:47.644+0000",
                     "Labels added [ai-cve-analyzed]\n"
                     "Requested by Sakshi from Slack via Chai Bot (oape_cve)"),
        ]
        picked = analyze_cve_comments._pick_chaibot_comment(comments)
        assert picked is not None
        assert "Disposition: Fixed" in picked
        assert "Labels added" not in picked

    def test_only_label_notes_means_none(self):
        comments = [
            _comment(CHAI, "2026-11-25T12:43:47.644+0000",
                     "Labels added [ai-cve-analyzed]\nvia Chai Bot (oape_cve)"),
        ]
        assert analyze_cve_comments._pick_chaibot_comment(comments) is None

    def test_label_note_case_and_spacing_insensitive(self):
        assert analyze_cve_comments._is_label_note("  Labels added [x]")
        assert analyze_cve_comments._is_label_note("labels removed [y]")
        assert not analyze_cve_comments._is_label_note("Labels affect the build")

    def test_human_comments_only_means_none(self):
        comments = [_comment(HUMAN, "2026-11-01T10:00:00.000+0000", "human note")]
        assert analyze_cve_comments._pick_chaibot_comment(comments) is None

    def test_empty_comment_list(self):
        assert analyze_cve_comments._pick_chaibot_comment([]) is None

    def test_empty_chaibot_body_means_none(self):
        comments = [_comment(CHAI, "2026-11-01T10:00:00.000+0000", "")]
        assert analyze_cve_comments._pick_chaibot_comment(comments) is None


class TestAdfToText:
    def test_blocks_get_newlines_inline_text_stays_joined(self):
        # Real chai-bot shape: a heading followed by a paragraph whose text
        # arrives as several marked text nodes.
        body = {
            "type": "doc",
            "content": [
                {
                    "type": "heading",
                    "attrs": {"level": 2},
                    "content": [{"type": "text", "text": "CVE-2026-56854 — main image"}],
                },
                {
                    "type": "paragraph",
                    "content": [
                        {"type": "text", "text": "Disposition: ", "marks": [{"type": "strong"}]},
                        {"type": "text", "text": "Fixed"},
                        {"type": "text", "text": " in 1.20.1."},
                    ],
                },
            ],
        }
        text = analyze_cve_comments._adf_to_text(body)
        assert text == "CVE-2026-56854 — main image\nDisposition: Fixed in 1.20.1."

    def test_single_paragraph_is_unchanged(self):
        body = {
            "type": "doc",
            "content": [
                {"type": "paragraph", "content": [{"type": "text", "text": "one line"}]}
            ],
        }
        assert analyze_cve_comments._adf_to_text(body) == "one line"
