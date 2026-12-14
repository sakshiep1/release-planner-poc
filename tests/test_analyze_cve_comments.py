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


class TestMapComponent:
    """affected_image / pscomponent label -> the canonical component enum."""

    def test_acmesolver_before_jetstack(self):
        # Real image name contains both "jetstack" and "acmesolver" —
        # acmesolver must win (checked first).
        assert (
            analyze_cve_comments._map_component(
                "cert-manager/jetstack-cert-manager-acmesolver-rhel9"
            )
            == "acmesolver"
        )

    def test_jetstack(self):
        assert (
            analyze_cve_comments._map_component("cert-manager/jetstack-cert-manager-rhel9")
            == "jetstack"
        )

    def test_bundle_maps_to_operator(self):
        assert (
            analyze_cve_comments._map_component("cert-manager/cert-manager-operator-bundle")
            == "operator"
        )

    def test_operator_rhel9(self):
        assert (
            analyze_cve_comments._map_component("cert-manager/cert-manager-operator-rhel9")
            == "operator"
        )

    def test_istio_csr(self):
        assert (
            analyze_cve_comments._map_component("cert-manager/cert-manager-istio-csr-rhel9")
            == "istio-csr"
        )

    def test_trust_manager(self):
        assert (
            analyze_cve_comments._map_component("cert-manager/cert-manager-trust-manager-rhel9")
            == "trust-manager"
        )

    def test_blank_affected_image_falls_back_to_pscomponent_label(self):
        assert (
            analyze_cve_comments._map_component(
                "", ["Security", "pscomponent:cert-manager-operator-container"]
            )
            == "operator"
        )

    def test_unmapped_when_nothing_matches(self):
        assert analyze_cve_comments._map_component("some-unrelated-image") == "unmapped"

    def test_unmapped_when_everything_blank(self):
        assert analyze_cve_comments._map_component("", []) == "unmapped"


class TestHasAiAnalysis:
    def test_label_present(self):
        assert analyze_cve_comments._has_ai_analysis(["Security", "ai-cve-analyzed"])

    def test_label_absent(self):
        assert not analyze_cve_comments._has_ai_analysis(["Security", "SecurityTracking"])

    def test_case_insensitive(self):
        assert analyze_cve_comments._has_ai_analysis(["AI-CVE-ANALYZED"])

    def test_empty_labels(self):
        assert not analyze_cve_comments._has_ai_analysis([])
        assert not analyze_cve_comments._has_ai_analysis(None)


class TestPairIds:
    def test_cve_with_no_ticket_is_bare_cve_id(self):
        pairs = analyze_cve_comments._pair_ids(["CVE-1"], {"CVE-1": []})
        assert pairs == ["CVE-1"]

    def test_cve_with_one_ticket_gets_component_suffix(self):
        ctx = {"CVE-1": [{"component": "operator"}]}
        assert analyze_cve_comments._pair_ids(["CVE-1"], ctx) == ["CVE-1:operator"]

    def test_cve_with_multiple_component_tickets_yields_multiple_pairs(self):
        """CVE-2026-78661-style case: one CVE, 4 Jira tickets, 4 components."""
        ctx = {
            "CVE-1": [
                {"component": "operator"},
                {"component": "jetstack"},
                {"component": "trust-manager"},
                {"component": "istio-csr"},
            ]
        }
        assert analyze_cve_comments._pair_ids(["CVE-1"], ctx) == [
            "CVE-1:operator",
            "CVE-1:jetstack",
            "CVE-1:trust-manager",
            "CVE-1:istio-csr",
        ]

    def test_two_tickets_same_component_collapse_to_one_pair(self):
        """Two Jira tickets can map to the same component (e.g. a duplicate
        tracker) — they must not produce a duplicate pair id."""
        ctx = {
            "CVE-1": [
                {"component": "istio-csr", "jira_key": "CM-1"},
                {"component": "istio-csr", "jira_key": "CM-2"},
            ]
        }
        assert analyze_cve_comments._pair_ids(["CVE-1"], ctx) == ["CVE-1:istio-csr"]


class TestNormalizeBuckets:
    def test_all_nine_keys_present_even_when_empty(self):
        buckets = analyze_cve_comments._normalize_buckets({}, ["CVE-1:operator"])
        assert set(buckets.keys()) == set(analyze_cve_comments.BUCKET_KEYS)
        assert len(analyze_cve_comments.BUCKET_KEYS) == 9

    def test_forgotten_pair_lands_in_needs_secondary_review(self):
        buckets = analyze_cve_comments._normalize_buckets(
            {"version-bump": ["CVE-1:operator"]},
            ["CVE-1:operator", "CVE-2:jetstack"],
        )
        assert buckets["version-bump"] == ["CVE-1:operator"]
        assert buckets["needs-secondary-review"] == ["CVE-2:jetstack"]

    def test_unknown_pair_from_llm_is_dropped(self):
        """The model must never invent a pair id outside the selected set."""
        buckets = analyze_cve_comments._normalize_buckets(
            {"version-bump": ["CVE-999:operator"]}, ["CVE-1:operator"],
        )
        assert buckets["version-bump"] == []
        assert buckets["needs-secondary-review"] == ["CVE-1:operator"]

    def test_duplicate_pair_counted_once(self):
        buckets = analyze_cve_comments._normalize_buckets(
            {
                "version-bump": ["CVE-1:operator"],
                "not-affected": ["CVE-1:operator"],
            },
            ["CVE-1:operator"],
        )
        assert buckets["version-bump"] == ["CVE-1:operator"]
        assert buckets["not-affected"] == []

    def test_new_bucket_keys_accepted(self):
        pairs = ["CVE-1:operator", "CVE-2:jetstack", "CVE-3:operator"]
        raw = {
            "sustaining-tag-needed": ["CVE-1:operator"],
            "go-stdlib-rebuild": ["CVE-2:jetstack"],
            "not-reachable": ["CVE-3:operator"],
        }
        buckets = analyze_cve_comments._normalize_buckets(raw, pairs)
        assert buckets["sustaining-tag-needed"] == ["CVE-1:operator"]
        assert buckets["go-stdlib-rebuild"] == ["CVE-2:jetstack"]
        assert buckets["not-reachable"] == ["CVE-3:operator"]
        assert buckets["needs-secondary-review"] == []


class TestGatherChaibotContextMultiTicket:
    """The overwrite bug: the same CVE tracked by one ticket per component
    must produce one context entry per ticket, not just the last one seen."""

    def test_multiple_tickets_for_one_cve_all_survive(self, monkeypatch):
        import sys
        import types

        fake_jira_discovery = types.ModuleType("src.services.jira_discovery")
        fake_jira_discovery._VULN_FIELDS = ["summary"]
        fake_jira_discovery._get_jira_credentials = lambda: (
            "https://jira.example", "tok", "me@example.com",
        )

        class _StubTicket:
            def __init__(self, jira_key, cve_id, affected_image, labels):
                self.jira_key = jira_key
                self.cve_id = cve_id
                self.affected_image = affected_image
                self.upstream_component = ""
                self.severity = "HIGH"
                self.cvss_score = 7.5
                self.status = "To Do"
                self.labels = labels

        tickets = [
            _StubTicket("CM-1", "CVE-1", "cert-manager/cert-manager-operator-rhel9", []),
            _StubTicket("CM-2", "CVE-1", "cert-manager/jetstack-cert-manager-rhel9", []),
            _StubTicket(
                "CM-3", "CVE-1", "cert-manager/cert-manager-trust-manager-rhel9",
                ["ai-cve-analyzed"],
            ),
            _StubTicket("CM-4", "CVE-1", "cert-manager/cert-manager-istio-csr-rhel9", []),
        ]

        async def _fake_query_jira_rest(*a, **kw):
            return [{"key": t.jira_key} for t in tickets]

        def _fake_parse_vulnerability_ticket(issue):
            return next(t for t in tickets if t.jira_key == issue["key"])

        async def _fake_fetch_issue_comments(*a, **kw):
            return []

        fake_jira_discovery._query_jira_rest = _fake_query_jira_rest
        fake_jira_discovery.parse_vulnerability_ticket = _fake_parse_vulnerability_ticket
        fake_jira_discovery.fetch_issue_comments = _fake_fetch_issue_comments

        monkeypatch.setitem(sys.modules, "src.services.jira_discovery", fake_jira_discovery)
        monkeypatch.setattr(analyze_cve_comments, "_jira_project", lambda: "CM")

        context = analyze_cve_comments._gather_chaibot_context(["CVE-1"], "cert-manager-1.20")

        assert len(context["CVE-1"]) == 4
        components = {c["component"] for c in context["CVE-1"]}
        assert components == {"operator", "jetstack", "trust-manager", "istio-csr"}
        by_component = {c["component"]: c for c in context["CVE-1"]}
        assert by_component["trust-manager"]["ai_cve_analyzed"] is True
        assert by_component["operator"]["ai_cve_analyzed"] is False


class TestExtractFixedGoVersion:
    def test_with_patch(self):
        assert (
            analyze_cve_comments._extract_fixed_go_version("Fixed in go1.25.4.")
            == "1.25.4"
        )

    def test_without_patch(self):
        assert (
            analyze_cve_comments._extract_fixed_go_version("requires go 1.25")
            == "1.25"
        )

    def test_no_version_present(self):
        assert analyze_cve_comments._extract_fixed_go_version("no go version here") == ""

    def test_empty_text(self):
        assert analyze_cve_comments._extract_fixed_go_version("") == ""


class TestSplitModules:
    def test_semicolon_separated(self):
        got = analyze_cve_comments._split_modules(
            "golang.org/x/net; golang.org/x/crypto"
        )
        assert got == ["golang.org/x/net", "golang.org/x/crypto"]

    def test_comma_and_newline_separated(self):
        got = analyze_cve_comments._split_modules(
            "golang.org/x/net, golang.org/x/crypto" + chr(10) + "golang.org/x/text"
        )
        assert got == ["golang.org/x/net", "golang.org/x/crypto", "golang.org/x/text"]

    def test_duplicate_collapses_to_one(self):
        got = analyze_cve_comments._split_modules(
            "golang.org/x/net; golang.org/x/net"
        )
        assert got == ["golang.org/x/net"]

    def test_blank_and_whitespace_only(self):
        assert analyze_cve_comments._split_modules("") == []
        assert analyze_cve_comments._split_modules("  ; , " + chr(10)) == []


class TestSustainingRepoName:
    def test_strips_module_path(self):
        assert analyze_cve_comments._sustaining_repo_name("golang.org/x/net") == "net"

    def test_blank(self):
        assert analyze_cve_comments._sustaining_repo_name("") == ""

    def test_package_path_resolves_to_module_root(self):
        # openshift-sustaining repos are named after the module root, not the
        # vulnerable package (the old last-segment split hit .../dnsmessage 404s).
        assert (
            analyze_cve_comments._sustaining_repo_name("golang.org/x/net/dnsmessage")
            == "net"
        )

    def test_crypto_package_path(self):
        assert analyze_cve_comments._sustaining_repo_name("golang.org/x/crypto/ssh") == "crypto"

    def test_text_package_path(self):
        assert analyze_cve_comments._sustaining_repo_name("golang.org/x/text/template") == "text"

    def test_major_version_suffix_strips_to_root(self):
        assert analyze_cve_comments._sustaining_repo_name("golang.org/x/net/v2") == "net"

    def test_stdlib_package_path_is_never_looked_up(self):
        # No host in the first segment -> Go stdlib; fixed by a Go rebuild,
        # never a sustaining go.mod replace.
        assert analyze_cve_comments._sustaining_repo_name("net/http") == ""

    def test_stdlib_crypto_tls_is_never_looked_up(self):
        assert analyze_cve_comments._sustaining_repo_name("crypto/tls") == ""

    def test_external_host_best_effort(self):
        # 3rd segment beats the old last segment ('v4').
        assert analyze_cve_comments._sustaining_repo_name("github.com/golang-jwt/jwt/v4") == "jwt"


class TestCheckSustainingTag:
    def test_present_when_release_names_the_cve(self, monkeypatch):
        monkeypatch.setattr(analyze_cve_comments, "_sustaining_releases_cache", {})
        monkeypatch.setattr(
            analyze_cve_comments,
            "_github_json",
            lambda url: [
                {"tag_name": "v0.50.0-sec.4", "name": "", "body": "Fixes CVE-2026-1111"}
            ],
        )
        result = analyze_cve_comments._check_sustaining_tag("golang.org/x/net", "CVE-2026-1111")
        assert result == {
            "checked": True, "present": True, "tag": "v0.50.0-sec.4", "repo": "net",
        }

    def test_absent_when_no_release_mentions_it(self, monkeypatch):
        monkeypatch.setattr(analyze_cve_comments, "_sustaining_releases_cache", {})
        monkeypatch.setattr(
            analyze_cve_comments,
            "_github_json",
            lambda url: [{"tag_name": "v0.50.0-sec.1", "name": "", "body": "Fixes CVE-2026-9999"}],
        )
        result = analyze_cve_comments._check_sustaining_tag("golang.org/x/net", "CVE-2026-1111")
        assert result["checked"] is True
        assert result["present"] is False

    def test_degrades_gracefully_on_network_failure(self, monkeypatch):
        monkeypatch.setattr(analyze_cve_comments, "_sustaining_releases_cache", {})
        monkeypatch.setattr(analyze_cve_comments, "_github_json", lambda url: None)
        result = analyze_cve_comments._check_sustaining_tag("golang.org/x/net", "CVE-2026-1111")
        assert result == {"checked": False, "present": False, "tag": "", "repo": "net"}

    def test_blank_module_path_never_checked(self):
        result = analyze_cve_comments._check_sustaining_tag("", "CVE-2026-1111")
        assert result["checked"] is False


class TestUserMessageSustainingFacts:
    """_build_user_message emits one sustaining-tag fact per real module."""

    def _args(self):
        import argparse

        return argparse.Namespace(
            version="1.20.2", branch="cert-manager-1.20",
            channel="stable-v1.20", jira_key="CM-1",
        )

    def _run(self, monkeypatch, check_impl, upstream):
        monkeypatch.setattr(
            analyze_cve_comments, "_check_sustaining_tag", check_impl
        )
        ctx = {
            "CVE-1": [{
                "jira_key": "CM-1", "component": "jetstack",
                "ai_cve_analyzed": True,
                "severity": "HIGH", "cvss_score": 7.5,
                "upstream_component": upstream,
                "comments": "bump golang.org/x/net to v0.62.0",
            }]
        }
        msg = analyze_cve_comments._build_user_message(self._args(), ["CVE-1"], ctx)
        return [l for l in msg.splitlines() if "sustaining-tag fact" in l]

    def test_multi_module_emits_one_fact_per_module(self, monkeypatch):
        seen = []

        def fake_check(module, cve):
            seen.append(module)
            return {"checked": True, "present": False, "tag": "", "repo": "net" if module.endswith("net") else "crypto"}

        lines = self._run(
            monkeypatch, fake_check,
            "golang.org/x/net/dnsmessage; golang.org/x/crypto",
        )
        assert len(lines) == 2
        assert any("(module golang.org/x/net/dnsmessage)" in l for l in lines)
        assert any("(module golang.org/x/crypto)" in l for l in lines)
        assert seen == ["golang.org/x/net/dnsmessage", "golang.org/x/crypto"]

    def test_stdlib_module_emits_no_fact(self, monkeypatch):
        def fake_check(module, cve):
            return {"checked": False, "present": False, "tag": "", "repo": ""}

        lines = self._run(monkeypatch, fake_check, "net/http; crypto/tls")
        assert lines == []

    def test_uncheckable_module_emits_could_not_check_line(self, monkeypatch):
        def fake_check(module, cve):
            return {"checked": False, "present": False, "tag": "", "repo": "net"}

        lines = self._run(monkeypatch, fake_check, "golang.org/x/net")
        assert len(lines) == 1
        assert "could not be checked" in lines[0]


class TestCheckGoStream:
    def test_covered(self, monkeypatch):
        monkeypatch.setattr(analyze_cve_comments, "_go_stream_cache", {})
        monkeypatch.setattr(
            analyze_cve_comments,
            "_fetch_github_text",
            lambda repo, branch, path: "rhel-9-golang:\n  image: foo:v1.25.4\n",
        )
        result = analyze_cve_comments._check_go_stream("cert-manager-1.20", "1.25.4")
        assert result == {"checked": True, "covered": True, "image": "foo:v1.25.4"}

    def test_not_covered(self, monkeypatch):
        monkeypatch.setattr(analyze_cve_comments, "_go_stream_cache", {})
        monkeypatch.setattr(
            analyze_cve_comments,
            "_fetch_github_text",
            lambda repo, branch, path: "rhel-9-golang:\n  image: foo:v1.24.0\n",
        )
        result = analyze_cve_comments._check_go_stream("cert-manager-1.20", "1.25.4")
        assert result["checked"] is True
        assert result["covered"] is False

    def test_degrades_gracefully_when_file_missing(self, monkeypatch):
        monkeypatch.setattr(analyze_cve_comments, "_go_stream_cache", {})
        monkeypatch.setattr(analyze_cve_comments, "_fetch_github_text", lambda *a: "")
        result = analyze_cve_comments._check_go_stream("cert-manager-1.20", "1.25.4")
        assert result == {"checked": False, "covered": False, "image": ""}


class TestFallback:
    """No-LLM deterministic bucketing: signals that don't need the LLM."""

    def _args(self):
        return argparse_namespace(version="1.20.4", branch="cert-manager-1.20", channel="stable-v1.20", jira_key="CM-1")

    def test_no_ticket_found(self):
        result = analyze_cve_comments._fallback(self._args(), ["CVE-1"], {"CVE-1": []})
        assert result["buckets"]["needs-secondary-review"] == ["CVE-1"]
        assert "no Jira Vulnerability ticket found" in result["chaibot_prompt"]

    def test_missing_label_flagged_explicitly(self):
        ctx = {"CVE-1": [{"component": "operator", "ai_cve_analyzed": False, "comments": ""}]}
        result = analyze_cve_comments._fallback(self._args(), ["CVE-1"], ctx)
        assert result["buckets"]["no-chai-bot-analysis"] == ["CVE-1:operator"]
        assert "chai-bot analysis required" in result["chaibot_prompt"]

    def test_not_affected_keyword_detected_even_with_label(self):
        ctx = {
            "CVE-1": [{
                "component": "operator",
                "ai_cve_analyzed": True,
                "comments": "Disposition: Not affected — vulnerable code path unused.",
            }]
        }
        result = analyze_cve_comments._fallback(self._args(), ["CVE-1"], ctx)
        assert result["buckets"]["not-affected"] == ["CVE-1:operator"]

    def test_analyzed_but_inconclusive_stays_needs_secondary_review(self):
        ctx = {
            "CVE-1": [{
                "component": "operator",
                "ai_cve_analyzed": True,
                "comments": "Upgrade to v1.2.3 recommended.",
            }]
        }
        result = analyze_cve_comments._fallback(self._args(), ["CVE-1"], ctx)
        assert result["buckets"]["needs-secondary-review"] == ["CVE-1:operator"]

    def test_coverage_is_100_percent_across_multi_component_cve(self):
        ctx = {
            "CVE-1": [
                {"component": "operator", "ai_cve_analyzed": False, "comments": ""},
                {"component": "jetstack", "ai_cve_analyzed": True, "comments": "not affected"},
            ]
        }
        result = analyze_cve_comments._fallback(self._args(), ["CVE-1"], ctx)
        covered = sum(len(v) for v in result["buckets"].values())
        assert covered == 2
        assert result["component_prompts"] == {}

    def test_two_tickets_same_component_collapse_to_one_bucket_entry(self):
        """Two Jira tickets mapped to the same component (e.g. a duplicate
        tracker) must not produce a duplicate pair id in the buckets output."""
        ctx = {
            "CVE-1": [
                {"component": "istio-csr", "jira_key": "CM-1", "ai_cve_analyzed": True, "comments": "not affected"},
                {"component": "istio-csr", "jira_key": "CM-2", "ai_cve_analyzed": True, "comments": "not affected"},
            ]
        }
        result = analyze_cve_comments._fallback(self._args(), ["CVE-1"], ctx)
        covered = sum(len(v) for v in result["buckets"].values())
        assert covered == 1
        assert result["buckets"]["not-affected"] == ["CVE-1:istio-csr"]

    def test_two_tickets_same_component_combines_analysis(self):
        """If any ticket for a component has the analyzed label, the pair is
        decided from the analyzed one(s), not dropped to no-chai-bot-analysis just
        because a second duplicate ticket lacks it."""
        ctx = {
            "CVE-1": [
                {"component": "istio-csr", "jira_key": "CM-1", "ai_cve_analyzed": False, "comments": ""},
                {"component": "istio-csr", "jira_key": "CM-2", "ai_cve_analyzed": True, "comments": "not affected"},
            ]
        }
        result = analyze_cve_comments._fallback(self._args(), ["CVE-1"], ctx)
        assert result["buckets"]["not-affected"] == ["CVE-1:istio-csr"]


def argparse_namespace(**kwargs):
    import argparse

    return argparse.Namespace(**kwargs)
