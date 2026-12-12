"""Tests for the CSP object-src/base-uri audit (CSP-004).

The check reports enforced Content-Security-Policy headers on HTML
responses when neither the effective object-src nor an explicit
base-uri is restrictive.  Effective object-src falls back to
default-src, while base-uri has no such fallback.
"""
import threading
from types import SimpleNamespace

from xploit.modules.general import GeneralModule
from xploit.scanner import LOW


class Resp:
    def __init__(self, text="", status_code=200, headers=None, url="http://x/"):
        self.text = text
        self.status_code = status_code
        self.ok = 200 <= status_code < 300
        self.headers = headers or {}
        self.url = url
        self.content = text.encode()
        self.raw = SimpleNamespace(headers={})


class FakeScanner:
    def __init__(self, root="http://x/"):
        self.root = root
        self.param_hints = {}
        self.findings = []
        self.errors = []
        self._lock = threading.Lock()
        self._finding_keys = set()
        self.timeout = 10
        self.target_profile = {}
        self.pages = {}
        self.forms = []
        self.request_count = 0
        self.mode = "active"
        self.on_finding = None

    def _request(self, method, url, **kwargs):
        self.request_count += 1
        return Resp("")

    def map_probes(self, func, items):
        for item in items:
            func(item)

    def add_finding_deduped(self, finding, key=None):
        with self._lock:
            self.findings.append(finding)

    def gate_and_add(self, finding):
        with self._lock:
            self.findings.append(finding)


def _page(url, csp):
    return Resp(url=url, headers={
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": csp,
    })


def _run(pages):
    scanner = FakeScanner()
    scanner.pages = pages
    module = GeneralModule(scanner)
    module._check_csp_object_base()
    return [f for f in scanner.findings if f.id == "CSP-004"]


def test_neither_object_src_nor_base_uri_flags():
    url = "http://x/"
    assert len(_run({url: _page(url, "default-src https:; script-src 'self'")})) == 1


def test_script_src_locked_down_without_object_or_base_flags():
    url = "http://x/"
    assert len(_run({url: _page(url, "script-src 'self'")})) == 1


def test_object_src_none_only_does_not_flag():
    url = "http://x/"
    assert _run({url: _page(url, "object-src 'none'")}) == []


def test_object_src_self_only_does_not_flag():
    url = "http://x/"
    assert _run({url: _page(url, "object-src 'self'")}) == []


def test_base_uri_self_only_does_not_flag():
    url = "http://x/"
    assert _run({url: _page(url, "base-uri 'self'")}) == []


def test_base_uri_none_only_does_not_flag():
    url = "http://x/"
    assert _run({url: _page(url, "base-uri 'none'")}) == []


def test_default_src_none_protects_object_src_without_base_uri():
    url = "http://x/"
    assert _run({url: _page(url, "default-src 'none'")}) == []


def test_default_src_self_protects_object_src_without_base_uri():
    url = "http://x/"
    assert _run({url: _page(url, "default-src 'self'")}) == []


def test_object_src_wildcard_without_base_uri_flags():
    url = "http://x/"
    assert len(_run({url: _page(url, "object-src *")})) == 1


def test_object_src_https_scheme_without_base_uri_flags():
    url = "http://x/"
    assert len(_run({url: _page(url, "object-src https:")})) == 1


def test_object_src_self_with_external_host_without_base_uri_flags():
    url = "http://x/"
    assert len(_run({url: _page(url, "object-src 'self' https://cdn.example")})) == 1


def test_base_uri_wildcard_without_object_src_flags():
    url = "http://x/"
    assert len(_run({url: _page(url, "base-uri *")})) == 1


def test_base_uri_https_scheme_without_object_src_flags():
    url = "http://x/"
    assert len(_run({url: _page(url, "base-uri https:")})) == 1


def test_base_uri_external_host_without_object_src_flags():
    url = "http://x/"
    assert len(_run({url: _page(url, "base-uri https://example.com")})) == 1


def test_no_csp_does_not_flag():
    url = "http://x/"
    assert _run({url: Resp(url=url, headers={"Content-Type": "text/html"})}) == []


def test_report_only_csp_does_not_flag():
    url = "http://x/"
    assert _run({url: Resp(url=url, headers={
        "Content-Type": "text/html",
        "Content-Security-Policy-Report-Only": "script-src 'self'",
    })}) == []


def test_report_only_does_not_override_enforced_policy():
    url = "http://x/"
    findings = _run({url: Resp(url=url, headers={
        "Content-Type": "text/html",
        "Content-Security-Policy": "script-src 'self'",
        "Content-Security-Policy-Report-Only": "object-src 'none'; base-uri 'none'",
    })})
    assert len(findings) == 1


def test_non_html_response_does_not_flag():
    url = "http://x/api"
    assert _run({url: Resp(url=url, headers={
        "Content-Type": "application/json",
        "Content-Security-Policy": "script-src 'self'",
    })}) == []


def test_two_pages_on_same_host_produce_one_finding():
    first, second = "http://x/login", "http://x/account"
    findings = _run({
        first: _page(first, "script-src 'self'"),
        second: _page(second, "script-src 'self'"),
    })
    assert len(findings) == 1
    assert findings[0].url == first
    assert "2 HTML pages" in findings[0].evidence


def test_two_hosts_produce_two_findings():
    first, second = "http://one.example/", "http://two.example/"
    findings = _run({
        first: _page(first, "script-src 'self'"),
        second: _page(second, "script-src 'self'"),
    })
    assert len(findings) == 2
    assert {f.url for f in findings} == {first, second}


def test_uppercase_directive_and_keyword_do_not_flag():
    url = "http://x/"
    assert _run({url: _page(url, "OBJECT-SRC 'NONE'")}) == []


def test_unquoted_keywords_are_hostnames_and_flag():
    # Unquoted none/self are host sources in CSP, not keywords, so
    # they give no protection (Gemini review, 2026-12-12).
    url = "http://x/"
    assert len(_run({url: _page(url, "object-src none")})) == 1
    assert len(_run({url: _page(url, "base-uri self")})) == 1


def test_explicit_object_src_overrides_restrictive_default_src():
    url = "http://x/"
    assert len(_run({url: _page(url, "default-src 'none'; object-src https:")})) == 1


def test_explicit_restrictive_object_src_overrides_default_src():
    url = "http://x/"
    assert _run({url: _page(url, "default-src https:; object-src 'none'")}) == []


def test_base_uri_does_not_inherit_from_default_src():
    url = "http://x/"
    assert len(_run({url: _page(url, "default-src 'self'; object-src https:")})) == 1


def test_empty_object_src_falls_back_to_default_src():
    # An empty directive carries no source list, so the default-src
    # fallback applies (integration fix to the drafted test).
    url = "http://x/"
    assert _run({url: _page(url, "default-src 'none'; object-src; script-src 'self'")}) == []


def test_empty_directives_do_not_protect():
    url = "http://x/"
    assert len(_run({url: _page(url, "object-src; base-uri")})) == 1


def test_empty_csp_does_not_flag():
    url = "http://x/"
    assert _run({url: _page(url, "")}) == []


def test_missing_content_type_still_flags():
    url = "http://x/"
    findings = _run({url: Resp(url=url, headers={
        "Content-Security-Policy": "script-src 'self'",
    })})
    assert len(findings) == 1


def test_none_response_is_skipped():
    assert _run({"http://x/": None}) == []


def test_restrictive_object_src_with_permissive_base_uri_does_not_flag():
    url = "http://x/"
    assert _run({url: _page(url, "object-src 'none'; base-uri https:")}) == []


def test_restrictive_base_uri_with_permissive_object_src_does_not_flag():
    url = "http://x/"
    assert _run({url: _page(url, "object-src https:; base-uri 'self'")}) == []


def test_evidence_groups_pages_and_caps_sample_paths():
    pages = {
        f"http://x/page-{i}": _page(f"http://x/page-{i}", "script-src 'self'")
        for i in range(7)
    }
    findings = _run(pages)
    assert len(findings) == 1
    evidence = findings[0].evidence
    assert "7 HTML pages" in evidence
    assert "host x" in evidence
    assert "/page-0" in evidence
    assert "/page-4" in evidence
    assert "/page-5" not in evidence
    assert "…" in evidence
    assert "script-src" not in evidence


def test_finding_metadata():
    url = "http://x/"
    findings = _run({url: _page(url, "script-src 'self'")})
    assert len(findings) == 1
    finding = findings[0]
    assert finding.id == "CSP-004"
    assert finding.name == "CSP Lacks object-src/base-uri Restrictions"
    assert finding.category == "Content Security Policy"
    assert finding.severity == LOW
    assert finding.confidence == "High"
    assert finding.url == url
    assert finding.cwe == "CWE-693"
    assert "object-src" in finding.evidence
    assert "base-uri" in finding.evidence
    assert "object-src 'none'" in finding.remediation
    assert "base-uri 'self'" in finding.remediation


def test_mixed_none_and_self_quoted_keywords_do_not_flag():
    url = "http://x/"
    assert _run({url: _page(url, "object-src 'none' 'self'; base-uri 'self' 'none'")}) == []
