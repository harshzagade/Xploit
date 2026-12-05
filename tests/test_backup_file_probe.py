"""Backup-file exposure probe: .bak, ~ and .old variants of crawled pages.

Tests for ExposureModule._check_backup_files() / BAK-001 (MEDIUM, CWE-540).

Stub pattern copied from tests/test_sensitive_files.py.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlparse

from xploit.modules.exposure import ExposureModule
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
    """Minimal scanner stub.

    ``responses`` maps an exact URL path to the Resp (or None) the server
    returns for it; every unlisted path answers 404, so the random baseline
    path and any unregistered backup path stay out of the way.

    ``pages`` maps full page URLs to responses; it represents the crawled
    page set that _check_backup_files iterates.

    ``probe_paths`` accumulates every path the stub was asked to fetch so
    tests can assert which probes were (or were not) sent.
    """

    def __init__(self, root="http://x/", responses=None, pages=None):
        self.root = root
        self.param_hints = {}
        self.findings = []
        self.errors = []
        self._lock = threading.Lock()
        self._finding_keys = set()
        self.timeout = 10
        self.target_profile = {}
        self.pages = pages or {}
        self.forms = []
        self.request_count = 0
        self.probe_paths = []
        self.mode = "active"
        self.on_finding = None
        self.responses = responses or {}

    def _request(self, method, url, **kwargs):
        self.request_count += 1
        path = urlparse(url).path
        self.probe_paths.append(path)
        result = self.responses.get(path)
        if result is None and path not in self.responses:
            return Resp("Not Found", status_code=404, url=url)
        return result

    def _in_scope(self, url):
        return True

    def map_probes(self, func, items):
        for item in items:
            func(item)

    def add_finding_deduped(self, finding, key=None):
        with self._lock:
            self.findings.append(finding)

    def gate_and_add(self, finding):
        with self._lock:
            self.findings.append(finding)


# ---------------------------------------------------------------------------
# Helper: run only the backup-file check and return BAK-001 findings.
# ---------------------------------------------------------------------------

def _run_backup_check(scanner: FakeScanner):
    module = ExposureModule(scanner)
    module._check_backup_files()
    return [f for f in scanner.findings if f.id == "BAK-001"]


# ---------------------------------------------------------------------------
# A minimal crawled-page response used wherever the page content itself
# does not matter to the test.
# ---------------------------------------------------------------------------

_PAGE_RESP = Resp("<html><body>hello</body></html>", status_code=200)
_BACKUP_BODY = "<?php $db_pass = 'hunter2'; ?>"


class TestBackupFileProbe:
    # (a) .bak variant answering 200 flags BAK-001 with the backup URL,
    #     MEDIUM severity, and CWE-540.
    def test_bak_variant_200_flags_bak_001(self):
        scanner = FakeScanner(
            pages={"http://x/login.php": _PAGE_RESP},
            responses={"/login.php.bak": Resp(_BACKUP_BODY)},
        )
        findings = _run_backup_check(scanner)
        assert len(findings) == 1
        f = findings[0]
        assert f.id == "BAK-001"
        assert f.name == "Backup File Exposure"
        assert f.severity == MEDIUM
        assert f.cwe == "CWE-540"
        assert f.url == "http://x/login.php.bak"
        assert f.category == "Sensitive Data Exposure"
        assert f.confidence == "High"

    # (b) ~ variant answering 200 flags BAK-001.
    def test_tilde_variant_200_flags_bak_001(self):
        scanner = FakeScanner(
            pages={"http://x/index.html": _PAGE_RESP},
            responses={"/index.html~": Resp(_BACKUP_BODY)},
        )
        findings = _run_backup_check(scanner)
        assert len(findings) == 1
        assert findings[0].id == "BAK-001"
        assert findings[0].url == "http://x/index.html~"

    # (c) .old variant answering 200 flags BAK-001.
    def test_old_variant_200_flags_bak_001(self):
        scanner = FakeScanner(
            pages={"http://x/config.php": _PAGE_RESP},
            responses={"/config.php.old": Resp(_BACKUP_BODY)},
        )
        findings = _run_backup_check(scanner)
        assert len(findings) == 1
        assert findings[0].id == "BAK-001"
        assert findings[0].url == "http://x/config.php.old"

    # (d) All three variants 404 → no findings.
    def test_all_404_produces_no_findings(self):
        scanner = FakeScanner(
            pages={"http://x/app.php": _PAGE_RESP},
            responses={
                "/app.php.bak": Resp("Not Found", status_code=404),
                "/app.php~": Resp("Not Found", status_code=404),
                "/app.php.old": Resp("Not Found", status_code=404),
            },
        )
        assert _run_backup_check(scanner) == []

    # (e) Soft-404 baseline: backup path answers 200 with a body whose length
    #     is within 500 bytes of the baseline → no finding.
    def test_soft_404_baseline_suppresses_finding(self):
        # The baseline probe goes to a random /xploit-random-*.html path.
        # We respond to ALL paths with the same generic body so both the
        # baseline and the backup path return near-identical responses.
        generic_body = "A" * 2000  # any fixed body > 500 bytes
        scanner = FakeScanner(
            pages={"http://x/page.php": _PAGE_RESP},
        )

        # Override _request so every path, including the random baseline
        # and /page.php.bak, returns the same body length.
        def soft_404_request(method, url, **kwargs):
            scanner.request_count += 1
            path = urlparse(url).path
            scanner.probe_paths.append(path)
            return Resp(generic_body, status_code=200, url=url)

        scanner._request = soft_404_request
        module = ExposureModule(scanner)
        module._check_backup_files()
        bak_findings = [f for f in scanner.findings if f.id == "BAK-001"]
        assert bak_findings == []

    # (f) A backup path answering 403 → no finding.
    def test_403_produces_no_finding(self):
        scanner = FakeScanner(
            pages={"http://x/admin.php": _PAGE_RESP},
            responses={
                "/admin.php.bak": Resp("Forbidden", status_code=403),
                "/admin.php~": Resp("Forbidden", status_code=403),
                "/admin.php.old": Resp("Forbidden", status_code=403),
            },
        )
        assert _run_backup_check(scanner) == []

    # (g) A crawled page URL with a query string is probed at its bare path.
    def test_query_string_stripped_before_probing(self):
        # The crawled URL carries ?id=1 but the backup probe must target
        # /search.php.bak, not /search.php?id=1.bak.
        scanner = FakeScanner(
            pages={"http://x/search.php?id=1": _PAGE_RESP},
            responses={"/search.php.bak": Resp(_BACKUP_BODY)},
        )
        _run_backup_check(scanner)
        # The probed paths must include the bare backup variant.
        assert "/search.php.bak" in scanner.probe_paths
        # The query-suffixed form must never have been probed.
        assert all(
            "?id=1" not in p for p in scanner.probe_paths
        ), "query string leaked into probe path"

    # Several crawled URLs sharing one path (?id=1 vs ?id=2) must probe
    # each backup variant once, not once per query string.
    def test_shared_path_probed_once(self):
        scanner = FakeScanner(
            pages={
                "http://x/search.php?id=1": _PAGE_RESP,
                "http://x/search.php?id=2": _PAGE_RESP,
            },
            responses={"/search.php.bak": Resp(_BACKUP_BODY)},
        )
        findings = _run_backup_check(scanner)
        assert len(findings) == 1
        assert scanner.probe_paths.count("/search.php.bak") == 1
        assert scanner.probe_paths.count("/search.php~") == 1
        assert scanner.probe_paths.count("/search.php.old") == 1

    # (h) A directory page URL ending in "/" produces no backup probes.
    def test_directory_url_skipped(self):
        scanner = FakeScanner(
            pages={"http://x/admin/": _PAGE_RESP},
        )
        _run_backup_check(scanner)
        # No backup path should have been probed for a directory URL.
        assert all(
            not p.startswith("/admin/.") and not p.endswith("~")
            for p in scanner.probe_paths
            if "xploit-random" not in p
        )

    # (i) Passive mode: calling run() with mode="passive" sends no backup probes.
    def test_passive_mode_sends_no_backup_probes(self):
        scanner = FakeScanner(
            pages={"http://x/login.php": _PAGE_RESP},
            responses={"/login.php.bak": Resp(_BACKUP_BODY)},
        )
        scanner.mode = "passive"
        ExposureModule(scanner).run()
        # None of the backup-variant suffixes may appear in probe_paths.
        for path in scanner.probe_paths:
            assert not path.endswith(".bak"), f"unexpected .bak probe in passive mode: {path}"
            assert not path.endswith("~"), f"unexpected ~ probe in passive mode: {path}"
            assert not path.endswith(".old"), f"unexpected .old probe in passive mode: {path}"
        assert [f for f in scanner.findings if f.id == "BAK-001"] == []

    # Evidence content checks: backup path and original path must be named;
    # no body content reproduced.
    def test_evidence_names_paths_not_body(self):
        scanner = FakeScanner(
            pages={"http://x/login.php": _PAGE_RESP},
            responses={"/login.php.bak": Resp(_BACKUP_BODY)},
        )
        findings = _run_backup_check(scanner)
        assert len(findings) == 1
        evidence = findings[0].evidence
        assert "/login.php.bak" in evidence
        assert "/login.php" in evidence
        # Body content (the simulated source code) must not appear.
        assert "hunter2" not in evidence
        assert "db_pass" not in evidence

    # Multiple crawled pages each produce three probes; only those answering
    # 200 (and clearing the baseline guard) fire findings.
    def test_multiple_pages_multiple_probes(self):
        scanner = FakeScanner(
            pages={
                "http://x/a.php": _PAGE_RESP,
                "http://x/b.php": _PAGE_RESP,
            },
            responses={
                "/a.php.bak": Resp(_BACKUP_BODY),
                # /b.php variants all 404 (default)
            },
        )
        findings = _run_backup_check(scanner)
        assert len(findings) == 1
        assert findings[0].url == "http://x/a.php.bak"

    # (j) Live end-to-end test against a local ThreadingHTTPServer fixture:
    #     /app.php.bak returns 200 with source-like content, /app.php returns
    #     200 — BAK-001 must fire.
    def test_live_end_to_end_bak_fires(self):
        import requests

        backup_body = b"<?php $password = 'secret'; ?>"

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/app.php.bak":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(backup_body)))
                    self.end_headers()
                    self.wfile.write(backup_body)
                elif self.path == "/app.php":
                    data = b"<html><body>app</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            root = f"http://127.0.0.1:{port}/"

            # Build a real-request scanner stub with pages pre-populated
            # so _check_backup_files knows which paths to probe.
            page_url = f"http://127.0.0.1:{port}/app.php"
            page_resp = requests.get(page_url, timeout=5)

            scanner = FakeScanner(
                root=root,
                pages={page_url: page_resp},
            )

            def real_request(method, url, **kwargs):
                kwargs.pop("quiet", None)
                return requests.request(method, url, timeout=5, **kwargs)

            scanner._request = real_request

            module = ExposureModule(scanner)
            module._check_backup_files()

            bak_findings = [f for f in scanner.findings if f.id == "BAK-001"]
            assert len(bak_findings) == 1
            f = bak_findings[0]
            assert f.url == f"http://127.0.0.1:{port}/app.php.bak"
            assert f.severity == MEDIUM
            assert f.cwe == "CWE-540"
            assert "/app.php.bak" in f.evidence
            assert "/app.php" in f.evidence
        finally:
            server.shutdown()
            server.server_close()
