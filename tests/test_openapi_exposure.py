"""OpenAPI/Swagger spec exposure probe: a server that publishes
/openapi.json or /swagger.json hands over its whole API surface, so the
report notes each live spec as one INFO finding (API-001, CWE-200).
Only a 200 whose body parses as JSON carrying an "openapi" or "swagger"
string field flags — a missing file, a non-200 answer, a non-JSON body,
or JSON without the field flags nothing. No replayable proof is
attached: the finding is the document itself.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
        # _check_session_cookies reads res.raw.headers.getlist; a plain
        # dict has no getlist, so the fallback branch is taken.
        self.raw = SimpleNamespace(headers={})


def _openapi_body(version="3.0.1", paths=("/users", "/admin")):
    return json.dumps({
        "openapi": version,
        "info": {"title": "Example", "version": "1.0.0"},
        "paths": {path: {} for path in paths},
    })


def _swagger_body(version="2.0", paths=("/users",)):
    return json.dumps({
        "swagger": version,
        "info": {"title": "Example", "version": "1.0.0"},
        "paths": {path: {} for path in paths},
    })


class FakeScanner:
    """Minimal scanner stub matching the pattern from test_stage3_context.py.

    ``spec_handler`` decides the GET /openapi.json and /swagger.json
    responses; every other request returns an empty 200 so the sibling
    checks stay quiet.
    """
    def __init__(self, root="http://x/", spec_handler=None):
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
        self.get_calls = []
        self.mode = "active"
        self.on_finding = None
        self.spec_handler = spec_handler or (lambda url: Resp(""))

    def _request(self, method, url, **kwargs):
        self.request_count += 1
        if method == "GET" and (
            url.endswith("/openapi.json") or url.endswith("/swagger.json")
        ):
            self.get_calls.append(url)
            return self.spec_handler(url)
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


def _run_openapi(scanner: FakeScanner):
    module = GeneralModule(scanner)
    module._check_openapi_exposure()
    return [f for f in scanner.findings if f.id == "API-001"]


class TestOpenapiExposure:
    def test_openapi_spec_flags_info(self):
        scanner = FakeScanner(spec_handler=lambda url: Resp(
            _openapi_body(), status_code=200, url=url,
        ) if url.endswith("/openapi.json") else Resp(
            "", status_code=404, url=url,
        ))
        findings = _run_openapi(scanner)
        assert len(findings) == 1
        assert findings[0].severity == INFO
        assert findings[0].category == "Information Disclosure"
        assert findings[0].cwe == "CWE-200"
        assert findings[0].url.endswith("/openapi.json")
        assert "openapi 3.0.1" in findings[0].evidence
        assert "2 path(s)" in findings[0].evidence

    def test_swagger_spec_flags_info(self):
        scanner = FakeScanner(spec_handler=lambda url: Resp(
            _swagger_body(), status_code=200, url=url,
        ) if url.endswith("/swagger.json") else Resp(
            "", status_code=404, url=url,
        ))
        findings = _run_openapi(scanner)
        assert len(findings) == 1
        assert findings[0].url.endswith("/swagger.json")
        assert "swagger 2.0" in findings[0].evidence
        assert "1 path(s)" in findings[0].evidence

    def test_both_specs_flag_twice(self):
        # Each published spec is its own finding, with its own URL.
        def handler(url):
            if url.endswith("/openapi.json"):
                return Resp(_openapi_body(), status_code=200, url=url)
            return Resp(_swagger_body(), status_code=200, url=url)

        scanner = FakeScanner(spec_handler=handler)
        findings = _run_openapi(scanner)
        assert len(findings) == 2
        assert {f.url for f in findings} == {
            "http://x/openapi.json", "http://x/swagger.json",
        }

    def test_probe_gets_both_spec_paths(self):
        scanner = FakeScanner(spec_handler=lambda url: Resp(
            _openapi_body(), status_code=200, url=url,
        ))
        _run_openapi(scanner)
        assert scanner.get_calls == [
            "http://x/openapi.json", "http://x/swagger.json",
        ]

    def test_spec_without_paths_object_still_flags(self):
        # "openapi" present but no paths dict: the spec is still live;
        # the path count is reported as zero.
        scanner = FakeScanner(spec_handler=lambda url: Resp(
            json.dumps({"openapi": "3.1.0"}), status_code=200, url=url,
        ) if url.endswith("/openapi.json") else Resp(
            "", status_code=404, url=url,
        ))
        findings = _run_openapi(scanner)
        assert len(findings) == 1
        assert "0 path(s)" in findings[0].evidence

    def test_json_without_spec_field_does_not_flag(self):
        scanner = FakeScanner(spec_handler=lambda url: Resp(
            json.dumps({"info": {"title": "Not a spec"}}),
            status_code=200, url=url,
        ))
        assert _run_openapi(scanner) == []

    def test_non_string_spec_field_does_not_flag(self):
        # {"openapi": 3} is not a real spec document.
        scanner = FakeScanner(spec_handler=lambda url: Resp(
            json.dumps({"openapi": 3}), status_code=200, url=url,
        ))
        assert _run_openapi(scanner) == []

    def test_non_json_body_does_not_flag(self):
        scanner = FakeScanner(spec_handler=lambda url: Resp(
            "<html>not a spec</html>", status_code=200, url=url,
        ))
        assert _run_openapi(scanner) == []

    def test_json_list_body_does_not_flag(self):
        scanner = FakeScanner(spec_handler=lambda url: Resp(
            "[1, 2, 3]", status_code=200, url=url,
        ))
        assert _run_openapi(scanner) == []

    def test_non_200_does_not_flag(self):
        scanner = FakeScanner(spec_handler=lambda url: Resp(
            _openapi_body(), status_code=404, url=url,
        ))
        assert _run_openapi(scanner) == []

    def test_request_failure_does_not_flag(self):
        scanner = FakeScanner(spec_handler=lambda url: None)
        assert _run_openapi(scanner) == []

    def test_check_does_not_run_in_passive_mode(self):
        scanner = FakeScanner(spec_handler=lambda url: Resp(
            _openapi_body(), status_code=200, url=url,
        ))
        scanner.mode = "passive"
        scanner.pages = {}
        scanner.forms = []
        GeneralModule(scanner).run()
        assert scanner.get_calls == []
        assert [f for f in scanner.findings if f.id == "API-001"] == []

    def test_check_runs_in_active_mode_via_run(self):
        scanner = FakeScanner(spec_handler=lambda url: Resp(
            _openapi_body(), status_code=200, url=url,
        ))
        scanner.pages = {}
        scanner.forms = []
        GeneralModule(scanner).run()
        assert len(scanner.get_calls) == 2
        assert [f for f in scanner.findings if f.id == "API-001"]

    def test_live_end_to_end_against_local_server(self):
        import requests

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/openapi.json":
                    data = _openapi_body(paths=("/users", "/admin", "/login")).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            scanner = FakeScanner(root=f"http://127.0.0.1:{port}/")

            def real_request(method, url, **kwargs):
                # Like test_robots_txt: drop the scanner-only kwargs
                # (quiet) and forward only what requests accepts.
                return requests.request(method, url, timeout=5)

            scanner._request = real_request
            findings = _run_openapi(scanner)
            assert len(findings) == 1
            assert findings[0].url.endswith("/openapi.json")
            assert "3 path(s)" in findings[0].evidence
        finally:
            server.shutdown()
            server.server_close()
