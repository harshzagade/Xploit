"""security.txt Expires staleness (SECTXT-002): a /.well-known/security.txt
whose Expires field is a date in the past means the disclosure channel is
effectively dead (RFC 9116 says consumers should ignore an expired file).
Flag it as SECTXT-002 (INFO, CWE-200) in addition to SECTXT-001.

Gate: fires only when the file is HTTP 200 AND has a Contact: field — the
same conditions under which SECTXT-001 fires. Missing Expires, unparseable
values, future dates, absent Contact:, non-200 responses, and passive mode
all suppress the finding.
"""
from __future__ import annotations

import threading
from types import SimpleNamespace

from xploit.modules.general import GeneralModule
from xploit.scanner import INFO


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
    """Minimal scanner stub.

    ``security_txt_handler`` decides the security.txt response; every other
    URL returns an empty 200 so sibling checks stay quiet.
    """
    def __init__(self, root="http://x/", security_txt_handler=None):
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
        self.probe_calls = []
        self.mode = "active"
        self.on_finding = None
        self.security_txt_handler = security_txt_handler or (lambda url: Resp(""))

    def _request(self, method, url, **kwargs):
        self.request_count += 1
        if "/.well-known/security.txt" in url:
            self.probe_calls.append(url)
            return self.security_txt_handler(url)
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


def _run(scanner: FakeScanner):
    """Run only _check_security_txt and return all SECTXT-002 findings."""
    module = GeneralModule(scanner)
    module._check_security_txt()
    return [f for f in scanner.findings if f.id == "SECTXT-002"]


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestSecurityTxtExpires:

    # (1) Expired full RFC 3339 datetime flags SECTXT-002 AND SECTXT-001.
    def test_expired_rfc3339_datetime_flags_sectxt002(self):
        scanner = FakeScanner(security_txt_handler=lambda url: Resp(
            "Contact: mailto:security@example.com\n"
            "Expires: 2020-01-01T00:00:00Z\n",
            status_code=200, url=url,
        ))
        findings = _run(scanner)
        assert len(findings) == 1
        f = findings[0]
        assert f.id == "SECTXT-002"
        assert f.severity == INFO
        assert f.cwe == "CWE-200"
        assert f.url.endswith("/.well-known/security.txt")
        assert "2020-01-01" in f.evidence
        # SECTXT-001 must also fire alongside SECTXT-002.
        all_ids = [x.id for x in scanner.findings]
        assert "SECTXT-001" in all_ids

    # (2) Expired date-only value (YYYY-MM-DD) flags SECTXT-002.
    def test_expired_date_only_flags(self):
        scanner = FakeScanner(security_txt_handler=lambda url: Resp(
            "Contact: mailto:security@example.com\n"
            "Expires: 2020-06-15\n",
            status_code=200, url=url,
        ))
        findings = _run(scanner)
        assert len(findings) == 1
        assert "2020-06-15" in findings[0].evidence

    # (3) Expired value with numeric timezone offset past in UTC flags.
    def test_expired_numeric_offset_past_in_utc_flags(self):
        # +14:00 is the furthest-ahead timezone; even so, 2020 is well past.
        scanner = FakeScanner(security_txt_handler=lambda url: Resp(
            "Contact: mailto:security@example.com\n"
            "Expires: 2020-03-01T12:00:00+14:00\n",
            status_code=200, url=url,
        ))
        findings = _run(scanner)
        assert len(findings) == 1
        # Evidence string names the UTC-normalised date.
        assert "2020" in findings[0].evidence

    # (3b) Lowercase trailing 'z' is accepted the same as 'Z'.
    def test_expired_lowercase_z_flags(self):
        scanner = FakeScanner(security_txt_handler=lambda url: Resp(
            "Contact: mailto:security@example.com\n"
            "Expires: 2020-01-01T00:00:00z\n",
            status_code=200, url=url,
        ))
        findings = _run(scanner)
        assert len(findings) == 1
        assert "2020-01-01" in findings[0].evidence

    # (3c) Date-only value carrying a trailing Z still parses (the Z is
    #     stripped before the date-only check, not appended to the date).
    def test_expired_date_only_with_z_flags(self):
        scanner = FakeScanner(security_txt_handler=lambda url: Resp(
            "Contact: mailto:security@example.com\n"
            "Expires: 2020-01-01Z\n",
            status_code=200, url=url,
        ))
        findings = _run(scanner)
        assert len(findings) == 1
        assert "2020-01-01" in findings[0].evidence

    # (4) Future Expires does NOT flag SECTXT-002, but SECTXT-001 still fires.
    def test_future_expires_does_not_flag_sectxt002(self):
        scanner = FakeScanner(security_txt_handler=lambda url: Resp(
            "Contact: mailto:security@example.com\n"
            "Expires: 2999-01-01T00:00:00Z\n",
            status_code=200, url=url,
        ))
        findings = _run(scanner)
        assert findings == []
        # SECTXT-001 still fires.
        all_ids = [x.id for x in scanner.findings]
        assert "SECTXT-001" in all_ids

    # (5) Missing Expires field does not flag SECTXT-002.
    def test_missing_expires_does_not_flag(self):
        scanner = FakeScanner(security_txt_handler=lambda url: Resp(
            "Contact: mailto:security@example.com\n",
            status_code=200, url=url,
        ))
        assert _run(scanner) == []

    # (6) Unparseable Expires value does not flag.
    def test_unparseable_expires_does_not_flag(self):
        scanner = FakeScanner(security_txt_handler=lambda url: Resp(
            "Contact: mailto:security@example.com\n"
            "Expires: not-a-date\n",
            status_code=200, url=url,
        ))
        assert _run(scanner) == []

    # (7) Expired Expires with NO Contact field does not flag (gated on
    #     the same condition as SECTXT-001).
    def test_expired_expires_without_contact_does_not_flag(self):
        scanner = FakeScanner(security_txt_handler=lambda url: Resp(
            "Expires: 2020-01-01T00:00:00Z\n"
            "Acknowledgments: https://example.com/hall-of-fame\n",
            status_code=200, url=url,
        ))
        assert _run(scanner) == []
        # Neither finding should fire.
        assert scanner.findings == []

    # (8) 404 response does not flag.
    def test_404_does_not_flag(self):
        scanner = FakeScanner(security_txt_handler=lambda url: Resp(
            "Not Found", status_code=404, url=url,
        ))
        assert _run(scanner) == []
        assert scanner.findings == []

    # (9) Passive mode: no probe is sent and nothing flags.
    #     Drive via GeneralModule.run() as the existing test does.
    def test_passive_mode_sends_no_probe_and_flags_nothing(self):
        scanner = FakeScanner(security_txt_handler=lambda url: Resp(
            "Contact: mailto:security@example.com\n"
            "Expires: 2020-01-01T00:00:00Z\n",
            status_code=200, url=url,
        ))
        scanner.mode = "passive"
        scanner.pages = {}
        scanner.forms = []
        GeneralModule(scanner).run()
        assert scanner.probe_calls == []
        assert [f for f in scanner.findings if f.id == "SECTXT-002"] == []
        assert [f for f in scanner.findings if f.id == "SECTXT-001"] == []
