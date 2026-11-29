"""Sensitive values in query strings: a password, API key, secret or
token carried in a crawled URL leaks into server logs, browser history,
Referer headers and shared links, so it is flagged as SENSURL-001
(MEDIUM, CWE-598). Matching is by parameter NAME stem (see
_is_sensitive_param), so any credential-shaped value is caught even
when it is not a JWT. Hits group per (host, parameter), and both the
finding URL and the evidence are redacted — the value itself never
reaches the report. Passive: inspects crawled page URLs only, no new
requests.
"""
from __future__ import annotations

import threading
from types import SimpleNamespace

from xploit.modules.general import GeneralModule
from xploit.scanner import MEDIUM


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


class FakeScanner:
    """Minimal scanner stub matching the pattern from test_jwt_in_url.py."""
    def __init__(self, root="https://x/"):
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


def _run_sensurl(pages):
    scanner = FakeScanner(root="https://x/")
    scanner.pages = pages
    module = GeneralModule(scanner)
    module._check_sensitive_query_params()
    return scanner, [f for f in scanner.findings if f.id == "SENSURL-001"]


class TestSensitiveQueryParams:
    def test_password_param_flags(self):
        _, findings = _run_sensurl({
            "https://x/login?user=alice&password=hunter2": Resp(),
        })
        assert len(findings) == 1
        assert findings[0].severity == MEDIUM
        assert findings[0].cwe == "CWE-598"
        assert findings[0].category == "Information Disclosure"
        assert findings[0].parameter == "password"
        # The value itself must never appear in the report.
        assert "hunter2" not in findings[0].evidence
        assert "hunter2" not in findings[0].url
        assert "[redacted]" in findings[0].url
        # The innocent parameter survives redaction.
        assert "user=alice" in findings[0].url

    def test_credential_param_names(self):
        # Each of these names carries a credential-shaped value.
        for name in ("api_key", "apikey", "access_token", "secret",
                     "client_secret", "auth_token", "token", "sessionid",
                     "private_key", "db_password", "user-token"):
            _, findings = _run_sensurl({
                f"https://x/a?{name}=somevalue123": Resp(),
            })
            assert len(findings) == 1, name

    def test_benign_param_names_do_not_flag(self):
        # Lookalikes and ordinary parameters: a bare `key` is a cache /
        # sort / lookup key, `bypass` and `compass` merely end in "pass",
        # and `secret_question` names a question, not a secret value.
        _, findings = _run_sensurl({
            "https://x/a?q=hello&page=2&id=42&key=abc&bypass=1"
            "&compass=north&secret_question=pets&sort_key=name": Resp(),
        })
        assert findings == []

    def test_empty_value_does_not_flag(self):
        _, findings = _run_sensurl({
            "https://x/a?password=&api_key=": Resp(),
        })
        assert findings == []

    def test_same_param_across_pages_groups_into_one(self):
        _, findings = _run_sensurl({
            "https://x/a?api_key=aaa": Resp(),
            "https://x/b?api_key=bbb": Resp(),
            "https://x/c?api_key=ccc": Resp(),
        })
        assert len(findings) == 1
        assert findings[0].parameter == "api_key"
        assert "+2 more URL(s)" in findings[0].evidence
        assert "aaa" not in findings[0].evidence
        assert "bbb" not in findings[0].evidence

    def test_different_hosts_are_separate_findings(self):
        _, findings = _run_sensurl({
            "https://x/a?api_key=aaa": Resp(),
            "https://y.example/a?api_key=bbb": Resp(),
        })
        assert len(findings) == 2

    def test_param_name_match_is_case_insensitive(self):
        _, findings = _run_sensurl({
            "https://x/a?API_KEY=somevalue123": Resp(),
        })
        assert len(findings) == 1
        assert findings[0].parameter == "API_KEY"

    def test_check_makes_no_requests(self):
        scanner, findings = _run_sensurl({
            "https://x/a?password=hunter2": Resp(),
        })
        assert len(findings) == 1
        assert scanner.request_count == 0
