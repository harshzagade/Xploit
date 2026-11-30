"""Report-layer secret redaction: a scan report must never reproduce the
leak it flags.

Crawled page URLs carrying sensitive query values (passwords, API keys,
tokens, JWTs) reach pages_seen, finding URLs and dry-run entry points
intact, and SENSDATA-008 evidence used to print the first 20 characters
of a JWT found in page source. The report layer now masks them:
sensitive-named query values become [redacted], JWT-shaped tokens
become <jwt-redacted>. The in-memory Finding keeps the real URL so
--retest can replay the proof and checkpoints can persist it — only
serialized reports redact.
"""
from __future__ import annotations

import json
import threading
from types import SimpleNamespace

from xploit.modules.sensitive_data import SensitiveDataModule
from xploit.reporting import (
    render_csv_report,
    render_html_report,
    render_json_report,
    render_junit_report,
    render_sarif_report,
    render_text_report,
)
from xploit.scanner import (
    Finding,
    ScanResult,
    redact_url_secrets,
)

# A distinctive fake JWT (the jwt.io example): no fragment of it may
# ever reach a report.
_FAKE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
    ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
_SECRET = "s3cr3t-value-9f8e7d6c"


class Resp:
    """Minimal requests.Response stand-in."""
    def __init__(self, text="", status_code=200, headers=None, url="http://x/"):
        self.text = text
        self.status_code = status_code
        self.ok = 200 <= status_code < 300
        self.headers = headers or {}
        self.url = url
        self.content = text.encode()
        self.raw = SimpleNamespace(headers={})


def _finding(**over):
    base = dict(
        id="XSS-001", name="Reflected XSS", category="xss",
        severity="HIGH", confidence="High",
        url="http://example.com/search?q=x", evidence="payload reflected",
        impact="script execution", remediation="encode output",
        parameter="q",
    )
    base.update(over)
    return Finding(**base)


def _result(findings=None, pages_seen=None, entry_points=None, status="ok"):
    return ScanResult(
        target="http://example.com/", normalized_target="example.com",
        started_at="2026-11-30T00:00:00", duration_seconds=1.5,
        status=status, scan_mode="full", scope_prefix="/",
        completion_percent=100, checks_run=["general"],
        pages_seen=pages_seen or [],
        forms_seen=0, findings=findings or [], errors=[],
        entry_points=entry_points or [],
    )


_LEAKY_URL = f"http://example.com/reset?token={_SECRET}&next=/home"
_JWT_URL = f"http://example.com/share?auth={_FAKE_JWT}&page=2"


class TestRedactUrlSecrets:
    def test_sensitive_param_value_redacted_others_kept(self):
        out = redact_url_secrets(_LEAKY_URL)
        assert _SECRET not in out
        assert "token=[redacted]" in out
        assert "next=/home" in out

    def test_jwt_shaped_value_redacted(self):
        out = redact_url_secrets(_JWT_URL)
        assert _FAKE_JWT not in out
        assert "auth=<jwt-redacted>" in out
        assert "page=2" in out

    def test_jwt_in_non_sensitive_param_redacted(self):
        # A JWT carried in a benign-named param is still a secret.
        out = redact_url_secrets(f"http://example.com/?next={_FAKE_JWT}")
        assert _FAKE_JWT not in out
        assert "<jwt-redacted>" in out

    def test_benign_url_returned_unchanged(self):
        url = "http://example.com/search?q=hello&page=2"
        assert redact_url_secrets(url) == url

    def test_url_without_query_returned_unchanged(self):
        url = "http://example.com/about"
        assert redact_url_secrets(url) == url

    def test_bare_key_param_not_redacted(self):
        # A bare `key` is a cache/sort key, not a credential (SENSURL-001
        # precedent) — the URL passes through untouched.
        url = "http://example.com/?key=abc123&sort=name"
        assert redact_url_secrets(url) == url

    def test_empty_and_fragment_only_inputs(self):
        assert redact_url_secrets("") == ""
        assert redact_url_secrets("http://example.com/#frag") == (
            "http://example.com/#frag"
        )


class TestScanResultToDictRedaction:
    def test_pages_seen_redacted_in_dict(self):
        result = _result(pages_seen=[_LEAKY_URL, _JWT_URL,
                                     "http://example.com/about"])
        data = result.to_dict()
        joined = "\n".join(data["pages_seen"])
        assert _SECRET not in joined
        assert _FAKE_JWT not in joined
        assert "token=[redacted]" in joined
        assert "auth=<jwt-redacted>" in joined
        assert "http://example.com/about" in data["pages_seen"]

    def test_finding_url_and_proof_url_redacted_in_dict(self):
        finding = _finding(
            url=_LEAKY_URL,
            proof_method="GET", proof_url=_JWT_URL, proof_marker="x",
        )
        data = _result([finding]).to_dict()
        serialized = data["findings"][0]
        assert _SECRET not in serialized["url"]
        assert _FAKE_JWT not in serialized["proof_url"]
        assert "token=[redacted]" in serialized["url"]
        assert "auth=<jwt-redacted>" in serialized["proof_url"]

    def test_finding_object_keeps_real_url(self):
        # Only the serialized form redacts: --retest replays the object
        # and checkpoints persist it, so the live URL must survive.
        finding = _finding(url=_LEAKY_URL, proof_url=_JWT_URL)
        _result([finding]).to_dict()
        assert finding.url == _LEAKY_URL
        assert finding.proof_url == _JWT_URL

    def test_finding_to_dict_stays_raw(self):
        # checkpoint.py serializes via finding.to_dict() — a redacted
        # proof URL there would break resume/retest.
        finding = _finding(url=_LEAKY_URL, proof_url=_JWT_URL)
        assert finding.to_dict()["url"] == _LEAKY_URL
        assert finding.to_dict()["proof_url"] == _JWT_URL

    def test_entry_points_redacted_in_dict(self):
        entries = [
            {"kind": "page", "url": _LEAKY_URL, "method": "GET",
             "parameters": ["token"]},
            {"kind": "form", "url": "http://example.com/login",
             "method": "POST", "parameters": [],
             "page_url": _JWT_URL},
        ]
        data = _result(entry_points=entries, status="dry-run").to_dict()
        joined = json.dumps(data["entry_points"])
        assert _SECRET not in joined
        assert _FAKE_JWT not in joined
        assert "token=[redacted]" in data["entry_points"][0]["url"]
        assert "next=/home" in data["entry_points"][0]["url"]
        assert "<jwt-redacted>" in data["entry_points"][1]["page_url"]


class TestRenderersRedact:
    def _leaky_result(self):
        return _result(
            findings=[_finding(url=_LEAKY_URL, severity="HIGH"),
                      _finding(id="INFO-001", name="Low note",
                               category="info", severity="LOW",
                               url=_JWT_URL, evidence="note")],
            pages_seen=[_LEAKY_URL],
        )

    def test_json_report_has_no_secret(self):
        out = render_json_report(self._leaky_result())
        assert _SECRET not in out
        assert _FAKE_JWT not in out
        assert "[redacted]" in out
        assert "<jwt-redacted>" in out

    def test_text_report_has_no_secret(self):
        out = render_text_report(self._leaky_result(), colors=False,
                                 min_severity="LOW")
        assert _SECRET not in out
        assert _FAKE_JWT not in out
        assert "[redacted]" in out
        assert "<jwt-redacted>" in out

    def test_csv_report_has_no_secret(self):
        out = render_csv_report(self._leaky_result())
        assert _SECRET not in out
        assert _FAKE_JWT not in out
        assert "[redacted]" in out

    def test_html_report_has_no_secret(self):
        out = render_html_report(self._leaky_result())
        assert _SECRET not in out
        assert _FAKE_JWT not in out
        assert "[redacted]" in out
        # The HTML renderer escapes the placeholder, so the redacted
        # token appears as &lt;jwt-redacted&gt;, never as a live token.
        assert "&lt;jwt-redacted&gt;" in out

    def test_sarif_report_has_no_secret(self):
        out = render_sarif_report(self._leaky_result())
        assert _SECRET not in out
        assert _FAKE_JWT not in out
        assert "[redacted]" in out

    def test_junit_report_has_no_secret(self):
        out = render_junit_report(self._leaky_result())
        assert _SECRET not in out
        assert _FAKE_JWT not in out
        assert "[redacted]" in out

    def test_dry_run_text_report_has_no_secret(self):
        result = _result(
            entry_points=[
                {"kind": "page", "url": _LEAKY_URL, "method": "GET",
                 "parameters": ["token"]},
                {"kind": "form", "url": "http://example.com/login",
                 "method": "POST", "parameters": [],
                 "page_url": _JWT_URL},
            ],
            status="dry-run",
        )
        out = render_text_report(result, colors=False)
        assert _SECRET not in out
        assert _FAKE_JWT not in out
        assert "[redacted]" in out
        assert "<jwt-redacted>" in out


class FakeScanner:
    """Minimal scanner stub for the sensitive-data module."""
    def __init__(self, pages):
        self.pages = pages
        self.findings = []
        self.errors = []
        self._lock = threading.Lock()
        self._finding_keys = set()
        self.mode = "active"
        self.on_finding = None

    def add_finding_deduped(self, finding, key=None):
        with self._lock:
            self.findings.append(finding)

    def gate_and_add(self, finding):
        with self._lock:
            self.findings.append(finding)


class TestSensdata008Evidence:
    def test_jwt_evidence_carries_no_token_fragment(self):
        page = f"<html><body>token: {_FAKE_JWT}</body></html>"
        scanner = FakeScanner(pages={
            "http://example.com/": Resp(page, headers={}),
        })
        SensitiveDataModule(scanner).run()
        findings = [f for f in scanner.findings if f.id == "SENSDATA-008"]
        assert len(findings) == 1
        assert _FAKE_JWT not in findings[0].evidence
        # Not even a truncated prefix of any segment may leak.
        assert "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV" not in findings[0].evidence
        assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in findings[0].evidence
        assert "(token redacted)" in findings[0].evidence
