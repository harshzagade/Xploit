"""Tests for the deprecated X-Frame-Options ALLOW-FROM audit (XFO-002).

ALLOW-FROM is ignored by modern browsers, so a root response relying
on it remains effectively unprotected against framing unless an
enforced CSP frame-ancestors directive is also present. The tests
also cover preservation of CLK-001, case-insensitive header names,
and directive-level parsing of frame-ancestors.
"""
import threading
from types import SimpleNamespace

from xploit.modules.general import GeneralModule
from xploit.scanner import LOW, MEDIUM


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


def _run(headers):
    scanner = FakeScanner()
    scanner.pages = {"http://x/": Resp(url="http://x/", headers=headers)}
    GeneralModule(scanner)._check_clickjacking()
    assert scanner.request_count == 0
    return [f for f in scanner.findings if f.id in {"CLK-001", "XFO-002"}]


def test_allow_from_flags_xfo_002_only():
    findings = _run({"x-frame-options": "ALLOW-FROM https://partner.example"})
    assert [f.id for f in findings] == ["XFO-002"]


def test_lowercase_allow_from_flags():
    assert [f.id for f in _run({"x-frame-options": "allow-from https://partner.example"})] == ["XFO-002"]


def test_allow_from_with_whitespace_flags():
    assert [f.id for f in _run({"x-frame-options": "  ALLOW-FROM   https://partner.example  "})] == ["XFO-002"]


def test_allow_from_without_origin_flags():
    assert [f.id for f in _run({"x-frame-options": "ALLOW-FROM"})] == ["XFO-002"]


def test_allow_from_with_frame_ancestors_does_not_flag():
    assert _run({
        "x-frame-options": "ALLOW-FROM https://partner.example",
        "content-security-policy": "frame-ancestors 'self'",
    }) == []


def test_deny_and_sameorigin_do_not_flag():
    assert _run({"x-frame-options": "DENY"}) == []
    assert _run({"x-frame-options": "sameorigin"}) == []


def test_no_anti_framing_headers_flags_clk_001_only():
    findings = _run({})
    assert [f.id for f in findings] == ["CLK-001"]
    assert findings[0].severity == MEDIUM
    assert findings[0].cwe == "CWE-1021"


def test_capital_case_header_name_deny_does_not_flag():
    assert _run({"X-Frame-Options": "DENY"}) == []


def test_mixed_case_header_name_allow_from_flags():
    assert [f.id for f in _run({"X-Frame-Options": "ALLOW-FROM https://partner.example"})] == ["XFO-002"]


def test_frame_ancestors_only_does_not_flag():
    assert _run({"content-security-policy": "frame-ancestors 'none'"}) == []


def test_frame_ancestors_in_report_uri_value_still_flags_clk_001():
    findings = _run({"content-security-policy": "default-src 'self'; report-uri /frame-ancestors-report"})
    assert [f.id for f in findings] == ["CLK-001"]


def test_empty_frame_ancestors_suppresses_nothing():
    # Integration fix: an empty directive has no source list.
    assert [f.id for f in _run({"content-security-policy": "frame-ancestors"})] == ["CLK-001"]
    assert [f.id for f in _run({
        "x-frame-options": "ALLOW-FROM https://partner.example",
        "content-security-policy": "frame-ancestors",
    })] == ["XFO-002"]


def test_invalid_values_do_not_flag():
    assert _run({"x-frame-options": "ALLOWALL"}) == []
    # Token boundary: ALLOW-FROMX is not ALLOW-FROM.
    assert _run({"x-frame-options": "ALLOW-FROMX https://partner.example"}) == []


def test_missing_or_none_root_page_does_not_flag():
    for pages in ({}, {"http://x/": None}):
        scanner = FakeScanner()
        scanner.pages = pages
        GeneralModule(scanner)._check_clickjacking()
        assert scanner.findings == []


def test_report_only_frame_ancestors_does_not_suppress():
    assert [f.id for f in _run({
        "x-frame-options": "ALLOW-FROM https://partner.example",
        "content-security-policy-report-only": "frame-ancestors 'self'",
    })] == ["XFO-002"]
    assert [f.id for f in _run({
        "content-security-policy-report-only": "frame-ancestors 'self'",
    })] == ["CLK-001"]


def test_uppercase_frame_ancestors_directive_does_not_flag():
    assert _run({
        "x-frame-options": "ALLOW-FROM https://partner.example",
        "Content-Security-Policy": "FRAME-ANCESTORS 'self'",
    }) == []


def test_xfo_evidence_value_is_capped():
    value = "ALLOW-FROM https://" + ("x" * 300) + ".example"
    findings = _run({"x-frame-options": value})
    assert len(findings) == 1
    assert "x" * 180 in findings[0].evidence
    assert "x" * 220 not in findings[0].evidence


def test_xfo_002_metadata():
    value = "ALLOW-FROM https://partner.example"
    findings = _run({"x-frame-options": value})
    assert len(findings) == 1
    finding = findings[0]
    assert finding.id == "XFO-002"
    assert finding.name == "Deprecated X-Frame-Options ALLOW-FROM"
    assert finding.category == "Clickjacking"
    assert finding.severity == LOW
    assert finding.confidence == "High"
    assert finding.url == "http://x/"
    assert finding.cwe == "CWE-693"
    assert value in finding.evidence
    assert "DENY" in finding.remediation
    assert "SAMEORIGIN" in finding.remediation
    assert "frame-ancestors" in finding.remediation
