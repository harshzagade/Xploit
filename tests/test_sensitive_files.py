"""Sensitive-file and /.DS_Store exposure probes: files such as /.git/HEAD, /.env or
/.git/config that answer 200 with tell-tale content are flagged as one
HIGH finding each (DATA-001, CWE-200). The .git/HEAD probe uses the
real uppercase path — a lowercase /.git/head misses the file on
case-sensitive servers — and its pattern is anchored to the start of
the body, so a page merely mentioning "ref:" in prose flags nothing.
The /.env probe is stricter still: a real .env file is KEY=value
lines, so it needs at least two distinct assignments and gets its own
finding (ENV-001, CWE-540) — a page that merely mentions "secret" or
"token" in prose flags nothing, and the evidence names keys, never
values. The /.git/config probe likewise gets its own finding
(GIT-002, CWE-540): a real git config file carries a [core] section,
so the header must sit at the start of a line, and the evidence names
remote names, never remote URLs. A soft-404 baseline guards against
apps that answer 200 for every path. The /.DS_Store probe gets its own
finding (DS-001, LOW, CWE-200): a real .DS_Store file starts with the
8-byte Bud1 magic header; a body where "Bud1" appears mid-file, or
any body that does not begin with the exact magic, flags nothing.
The /.git/logs/HEAD probe gets its own finding (GIT-003, HIGH,
CWE-540): a real reflog line is two 40-hex SHAs plus author, email,
epoch, timezone and a tab-separated message — a SHA mentioned in
prose, or a lone SHA on a line, flags nothing, and the evidence names
only the count of matching lines, never SHAs or author details.
The /.svn/wc.db probe gets its own finding (SVN-001, HIGH, CWE-540):
a real working-copy database is a SQLite file, so the response must
start with the 16-byte SQLite magic; a body with the magic mid-file,
or a page that merely mentions SQLite, flags nothing.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlparse

from xploit.modules.exposure import ExposureModule
from xploit.modules.sensitive_data import SensitiveDataModule
from xploit.scanner import HIGH, LOW, MEDIUM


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

    ``responses`` maps an exact URL path to the Resp (or None) the
    server returns for it; every unlisted path answers 404, and the
    random baseline path answers 404 too, so the soft-404 guard stays
    out of the way.
    """
    def __init__(self, root="http://x/", responses=None):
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
        self.probe_paths = []
        self.mode = "active"
        self.on_finding = None
        self.responses = responses or {}

    def _request(self, method, url, **kwargs):
        self.request_count += 1
        path = urlparse(url).path
        self.probe_paths.append(path)
        return self.responses.get(path, Resp("Not Found", status_code=404, url=url))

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


def _run_sensitive_files(scanner: FakeScanner):
    module = ExposureModule(scanner)
    module._check_sensitive_files()
    return [f for f in scanner.findings if f.id == "DATA-001"]


def _run_env_file(scanner: FakeScanner):
    module = ExposureModule(scanner)
    module._check_sensitive_files()
    return [f for f in scanner.findings if f.id == "ENV-001"]


def _run_git_config(scanner: FakeScanner):
    module = ExposureModule(scanner)
    module._check_sensitive_files()
    return [f for f in scanner.findings if f.id == "GIT-002"]


def _run_ds_store(scanner: FakeScanner):
    module = ExposureModule(scanner)
    module._check_sensitive_files()
    return [f for f in scanner.findings if f.id == "DS-001"]


def _run_git_reflog(scanner: FakeScanner):
    module = ExposureModule(scanner)
    module._check_sensitive_files()
    return [f for f in scanner.findings if f.id == "GIT-003"]


def _run_svn_wcdb(scanner: FakeScanner):
    module = ExposureModule(scanner)
    module._check_sensitive_files()
    return [f for f in scanner.findings if f.id == "SVN-001"]


_REFLOG_LINE_1 = (
    "0000000000000000000000000000000000000000 "
    "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2 "
    "Alice Example <alice@example.com> 1700000000 +0000\tcommit (initial): init"
)
_REFLOG_LINE_2 = (
    "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2 "
    "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef "
    "Bob Dev <bob@example.com> 1700001234 +0530\tcommit: add feature"
)
_REFLOG_BODY = _REFLOG_LINE_1 + "\n" + _REFLOG_LINE_2 + "\n"


_DS_MAGIC = "\x00\x00\x00\x01Bud1"


class TestSensitiveFiles:
    def test_git_head_exposed_flags_high(self):
        scanner = FakeScanner(responses={
            "/.git/HEAD": Resp("ref: refs/heads/main\n", status_code=200),
        })
        findings = _run_sensitive_files(scanner)
        assert len(findings) == 1
        assert findings[0].severity == HIGH
        assert findings[0].name == "Git HEAD Disclosure"
        assert findings[0].category == "Sensitive Data Exposure"
        assert findings[0].cwe == "CWE-200"
        assert findings[0].url.endswith("/.git/HEAD")

    def test_probe_uses_uppercase_head_path(self):
        # The probe must ask for the real /.git/HEAD: a lowercase
        # /.git/head misses the file on case-sensitive servers.
        scanner = FakeScanner(responses={
            "/.git/HEAD": Resp("ref: refs/heads/main\n", status_code=200),
        })
        _run_sensitive_files(scanner)
        assert "/.git/HEAD" in scanner.probe_paths
        assert "/.git/head" not in scanner.probe_paths

    def test_case_sensitive_server_flags_only_via_uppercase(self):
        # Server 404s the lowercase path but serves the real file:
        # the old lowercase probe would have missed this entirely.
        scanner = FakeScanner(responses={
            "/.git/head": Resp("Not Found", status_code=404),
            "/.git/HEAD": Resp("ref: refs/heads/main\n", status_code=200),
        })
        assert len(_run_sensitive_files(scanner)) == 1

    def test_ref_not_at_start_does_not_flag(self):
        # The pattern is anchored: "ref:" buried in prose is not a
        # .git/HEAD file.
        scanner = FakeScanner(responses={
            "/.git/HEAD": Resp(
                "This page mentions ref: refs/heads/main in passing.\n",
                status_code=200,
            ),
        })
        assert _run_sensitive_files(scanner) == []

    def test_ref_prefix_is_case_insensitive(self):
        scanner = FakeScanner(responses={
            "/.git/HEAD": Resp("REF: refs/heads/main\n", status_code=200),
        })
        assert len(_run_sensitive_files(scanner)) == 1

    def test_missing_file_does_not_flag(self):
        scanner = FakeScanner(responses={})
        assert _run_sensitive_files(scanner) == []

    def test_request_failure_does_not_flag(self):
        scanner = FakeScanner(responses={
            "/.git/HEAD": None,
        })
        assert _run_sensitive_files(scanner) == []

    def test_other_sensitive_files_still_probed(self):
        # The table edit touched only the .git/HEAD row: /.git/config
        # now flags as GIT-002, not DATA-001.
        scanner = FakeScanner(responses={
            "/.git/config": Resp("[core]\n\trepositoryformatversion = 0\n",
                                 status_code=200),
        })
        findings = _run_git_config(scanner)
        assert len(findings) == 1
        assert findings[0].name == "Git Config Exposure"
        assert _run_sensitive_files(scanner) == []

    def test_git_config_exposure_flags_git_002(self):
        scanner = FakeScanner(responses={
            "/.git/config": Resp(
                "[core]\n\trepositoryformatversion = 0\n"
                "[remote \"origin\"]\n"
                "\turl = https://user:pass@github.com/org/repo.git\n",
                status_code=200),
        })
        findings = _run_git_config(scanner)
        assert len(findings) == 1
        assert findings[0].severity == HIGH
        assert findings[0].name == "Git Config Exposure"
        assert findings[0].category == "Sensitive Data Exposure"
        assert findings[0].cwe == "CWE-540"
        assert findings[0].url.endswith("/.git/config")
        # Evidence names the remote, never the URL: the report must
        # not reproduce the leak it flags.
        assert "origin" in findings[0].evidence
        assert "user:pass" not in findings[0].evidence
        assert "github.com" not in findings[0].evidence
        # And it is GIT-002, not the generic DATA-001.
        assert _run_sensitive_files(scanner) == []

    def test_git_config_no_core_section_does_not_flag(self):
        # A body with only [remote] sections and no [core] is not a
        # real git config file.
        scanner = FakeScanner(responses={
            "/.git/config": Resp(
                "[remote \"origin\"]\n"
                "\turl = https://github.com/org/repo.git\n",
                status_code=200),
        })
        assert _run_git_config(scanner) == []

    def test_git_config_prose_mention_does_not_flag(self):
        # "[core]" mentioned mid-line in prose is not a config file.
        scanner = FakeScanner(responses={
            "/.git/config": Resp(
                "This page explains how the [core] section of a git "
                "config file works.\n",
                status_code=200),
        })
        assert _run_git_config(scanner) == []

    def test_git_config_core_header_case_insensitive(self):
        scanner = FakeScanner(responses={
            "/.git/config": Resp("[CORE]\n\trepositoryformatversion = 0\n",
                                 status_code=200),
        })
        assert len(_run_git_config(scanner)) == 1

    def test_env_file_flags_env_001(self):
        scanner = FakeScanner(responses={
            "/.env": Resp("DB_PASSWORD=hunter2\nAPP_KEY=base64:abc\n",
                          status_code=200),
        })
        findings = _run_env_file(scanner)
        assert len(findings) == 1
        assert findings[0].severity == HIGH
        assert findings[0].name == "Environment File Exposure"
        assert findings[0].category == "Sensitive Data Exposure"
        assert findings[0].cwe == "CWE-540"
        assert findings[0].url.endswith("/.env")
        # Evidence names the keys, never the values: the report must
        # not reproduce the leak it flags.
        assert "DB_PASSWORD" in findings[0].evidence
        assert "APP_KEY" in findings[0].evidence
        assert "hunter2" not in findings[0].evidence
        assert "base64:abc" not in findings[0].evidence
        # And it is ENV-001, not the generic DATA-001.
        assert _run_sensitive_files(scanner) == []

    def test_env_file_single_assignment_does_not_flag(self):
        # One KEY=value line alone is not a .env file: a page that
        # happens to contain a single assignment must not flag.
        scanner = FakeScanner(responses={
            "/.env": Resp("APP_KEY=base64:abc\n", status_code=200),
        })
        assert _run_env_file(scanner) == []

    def test_env_file_prose_mention_does_not_flag(self):
        # The old keyword pattern flagged any page mentioning "secret"
        # or "token": a prose page about secrets is not a .env file.
        scanner = FakeScanner(responses={
            "/.env": Resp(
                "This page explains how SECRET tokens and API keys work.\n"
                "Never put your PASSWORD in a public file.\n",
                status_code=200,
            ),
        })
        assert _run_env_file(scanner) == []

    def test_env_file_export_prefix_and_empty_values_flag(self):
        scanner = FakeScanner(responses={
            "/.env": Resp("export APP_KEY=\nDB_HOST=localhost\n",
                          status_code=200),
        })
        findings = _run_env_file(scanner)
        assert len(findings) == 1
        assert "APP_KEY" in findings[0].evidence
        assert "DB_HOST" in findings[0].evidence

    def test_env_file_commented_keys_do_not_count(self):
        # Commented-out assignments are not live secrets: only the two
        # real assignments count toward the two-key minimum.
        scanner = FakeScanner(responses={
            "/.env": Resp(
                "# DB_PASSWORD=hunter2\n"
                "APP_KEY=base64:abc\n"
                "DB_HOST=localhost\n",
                status_code=200,
            ),
        })
        findings = _run_env_file(scanner)
        assert len(findings) == 1
        assert "DB_PASSWORD" not in findings[0].evidence

    def test_check_does_not_run_in_passive_mode(self):
        scanner = FakeScanner(responses={
            "/.git/HEAD": Resp("ref: refs/heads/main\n", status_code=200),
            "/.env": Resp("DB_PASSWORD=hunter2\nAPP_KEY=base64:abc\n",
                          status_code=200),
            "/.git/config": Resp("[core]\n\trepositoryformatversion = 0\n",
                                 status_code=200),
        })
        scanner.mode = "passive"
        scanner.pages = {}
        scanner.forms = []
        ExposureModule(scanner).run()
        assert "/.git/HEAD" not in scanner.probe_paths
        assert "/.env" not in scanner.probe_paths
        assert "/.git/config" not in scanner.probe_paths
        assert [f for f in scanner.findings if f.id == "DATA-001"] == []
        assert [f for f in scanner.findings if f.id == "ENV-001"] == []
        assert [f for f in scanner.findings if f.id == "GIT-002"] == []

    # ------------------------------------------------------------------ #
    # ENV-002 — variant .env file exposure                                #
    # (/.env.local, /.env.production, /.env.development)                 #
    # ------------------------------------------------------------------ #

    def test_env_local_flags_env_002(self):
        scanner = FakeScanner(responses={
            "/.env.local": Resp("DB_PASSWORD=hunter2\nAPP_KEY=base64:abc\n",
                                status_code=200),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        findings = [f for f in scanner.findings if f.id == "ENV-002"]
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == HIGH
        assert f.name == "Environment File Exposure (Variant)"
        assert f.category == "Sensitive Data Exposure"
        assert f.cwe == "CWE-540"
        assert f.url.endswith("/.env.local")
        # Evidence names the keys and the variant path, never the values.
        assert "DB_PASSWORD" in f.evidence
        assert "APP_KEY" in f.evidence
        assert "hunter2" not in f.evidence
        assert "base64:abc" not in f.evidence
        assert "/.env.local" in f.evidence

    def test_env_production_flags_env_002(self):
        scanner = FakeScanner(responses={
            "/.env.production": Resp("DB_HOST=prod-db\nSECRET_KEY=abc123\n",
                                     status_code=200),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        findings = [f for f in scanner.findings if f.id == "ENV-002"]
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == HIGH
        assert f.url.endswith("/.env.production")
        assert "DB_HOST" in f.evidence
        assert "SECRET_KEY" in f.evidence
        assert "prod-db" not in f.evidence
        assert "abc123" not in f.evidence
        assert "/.env.production" in f.evidence

    def test_env_development_flags_env_002(self):
        scanner = FakeScanner(responses={
            "/.env.development": Resp("APP_URL=http://localhost\nDB_NAME=devdb\n",
                                      status_code=200),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        findings = [f for f in scanner.findings if f.id == "ENV-002"]
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == HIGH
        assert f.url.endswith("/.env.development")
        assert "APP_URL" in f.evidence
        assert "DB_NAME" in f.evidence
        assert "localhost" not in f.evidence
        assert "devdb" not in f.evidence
        assert "/.env.development" in f.evidence

    def test_env_variant_single_assignment_does_not_flag(self):
        # One KEY=value line alone is not a .env file: a page that
        # happens to contain a single assignment must not flag.
        scanner = FakeScanner(responses={
            "/.env.local": Resp("APP_KEY=base64:abc\n", status_code=200),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        assert [f for f in scanner.findings if f.id == "ENV-002"] == []

    def test_env_variant_prose_mention_does_not_flag(self):
        # A page that merely mentions "secret" or "token" in prose,
        # without actual KEY=value assignments, must not flag.
        scanner = FakeScanner(responses={
            "/.env.local": Resp(
                "This page explains how SECRET tokens and API keys work.\n"
                "Never put your PASSWORD in a public file.\n",
                status_code=200,
            ),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        assert [f for f in scanner.findings if f.id == "ENV-002"] == []

    def test_env_variant_soft_404_does_not_flag(self):
        # A 200 response whose body length is within 500 bytes of the
        # baseline (soft-404 guard) must not flag. The baseline probe
        # hits a random path, so every unlisted path answers 200 with
        # a generic page close in length to the .env body.
        body = "DB_PASSWORD=<redacted>\nAPP_KEY=base64:abc\n"
        generic = "x" * (len(body) + 100)
        scanner = FakeScanner(responses={
            "/.env.local": Resp(body, status_code=200),
        })
        orig_request = scanner._request

        def _request(method, url, **kwargs):
            path = urlparse(url).path
            if path in scanner.responses:
                return orig_request(method, url, **kwargs)
            return Resp(generic, status_code=200, url=url)

        scanner._request = _request
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        assert [f for f in scanner.findings if f.id == "ENV-002"] == []

    def test_env_variant_passive_mode_does_not_flag(self):
        scanner = FakeScanner(responses={
            "/.env.local": Resp("DB_PASSWORD=hunter2\nAPP_KEY=base64:abc\n",
                                status_code=200),
        })
        scanner.mode = "passive"
        scanner.pages = {}
        scanner.forms = []
        ExposureModule(scanner).run()
        assert "/.env.local" not in scanner.probe_paths
        assert [f for f in scanner.findings if f.id == "ENV-002"] == []

    # ------------------------------------------------------------------ #
    # AWS-001 — /.aws/credentials exposure                               #
    # ------------------------------------------------------------------ #

    def test_aws_credentials_flags_aws_001(self):
        scanner = FakeScanner(responses={
            "/.aws/credentials": Resp(
                "[default]\n"
                "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
                "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
                status_code=200,
            ),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        findings = [f for f in scanner.findings if f.id == "AWS-001"]

        assert len(findings) == 1
        f = findings[0]
        assert f.name == "AWS Credentials File Exposure"
        assert f.category == "Sensitive Data Exposure"
        assert f.severity == HIGH
        assert f.confidence == "High"
        assert f.cwe == "CWE-540"
        assert f.url.endswith("/.aws/credentials")
        assert "/.aws/credentials" in f.evidence
        assert "[default]" in f.evidence
        assert "AKIAIOSFODNN7EXAMPLE" not in f.evidence
        assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in f.evidence


    def test_aws_credentials_non_default_profile_flags_aws_001(self):
        scanner = FakeScanner(responses={
            "/.aws/credentials": Resp(
                "[myprofile]\n"
                "aws_access_key_id=AKIAIOSFODNN7EXAMPLE\n"
                "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
                status_code=200,
            ),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        findings = [f for f in scanner.findings if f.id == "AWS-001"]

        assert len(findings) == 1
        f = findings[0]
        assert f.severity == HIGH
        assert f.cwe == "CWE-540"
        assert f.url.endswith("/.aws/credentials")
        assert "[myprofile]" in f.evidence
        assert "AKIAIOSFODNN7EXAMPLE" not in f.evidence
        assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in f.evidence


    def test_aws_credentials_prose_does_not_flag(self):
        scanner = FakeScanner(responses={
            "/.aws/credentials": Resp(
                "AWS credentials documentation explains how to configure "
                "aws_access_key_id and aws_secret_access_key under the "
                "[default] profile in an AWS credentials file.",
                status_code=200,
            ),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        findings = [f for f in scanner.findings if f.id == "AWS-001"]

        assert len(findings) == 0


    def test_aws_credentials_profile_without_access_key_does_not_flag(self):
        scanner = FakeScanner(responses={
            "/.aws/credentials": Resp(
                "[default]\n"
                "region = us-east-1\n"
                "output = json\n"
                "aws_secret_access_key = EXAMPLE_SECRET_KEY\n",
                status_code=200,
            ),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        findings = [f for f in scanner.findings if f.id == "AWS-001"]

        assert len(findings) == 0


    def test_aws_credentials_404_does_not_flag(self):
        scanner = FakeScanner(responses={
            "/.aws/credentials": Resp(
                "[default]\n"
                "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
                "aws_secret_access_key = EXAMPLE_SECRET_KEY\n",
                status_code=404,
            ),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        findings = [f for f in scanner.findings if f.id == "AWS-001"]

        assert len(findings) == 0


    def test_aws_credentials_key_before_profile_does_not_flag(self):
        # The access key must sit under a profile header: a key line
        # before any [profile] header is not a credentials file.
        scanner = FakeScanner(responses={
            "/.aws/credentials": Resp(
                "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
                "[default]\n"
                "aws_secret_access_key = EXAMPLE_SECRET_KEY\n",
                status_code=200,
            ),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        findings = [f for f in scanner.findings if f.id == "AWS-001"]

        assert len(findings) == 0


    def test_aws_credentials_passive_mode_does_not_flag(self):
        scanner = FakeScanner(responses={
            "/.aws/credentials": Resp(
                "[default]\n"
                "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
                "aws_secret_access_key = EXAMPLE_SECRET_KEY\n",
                status_code=200,
            ),
        })
        scanner.mode = "passive"
        scanner.pages = {}
        scanner.forms = []
        ExposureModule(scanner).run()
        assert "/.aws/credentials" not in scanner.probe_paths
        assert [f for f in scanner.findings if f.id == "AWS-001"] == []

    # ------------------------------------------------------------------ #
    # DS-001 — /.DS_Store Bud1 magic detection                            #
    # ------------------------------------------------------------------ #

    def test_ds_store_magic_start_flags_ds_001(self):
        # A body that starts with the Bud1 magic must flag exactly one
        # DS-001 LOW finding with CWE-200 and a URL ending in /.DS_Store.
        scanner = FakeScanner(responses={
            "/.DS_Store": Resp(_DS_MAGIC + "rest of file", status_code=200),
        })
        findings = _run_ds_store(scanner)
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == LOW
        assert f.cwe == "CWE-200"
        assert f.url.endswith("/.DS_Store")
        assert f.id == "DS-001"
        assert f.name == ".DS_Store File Exposure"

    def test_ds_store_magic_start_does_not_flag_data_001(self):
        # The DS-001 branch returns early: a valid .DS_Store response
        # must never also produce a DATA-001 finding.
        scanner = FakeScanner(responses={
            "/.DS_Store": Resp(_DS_MAGIC + "rest of file", status_code=200),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        assert [f for f in scanner.findings if f.id == "DATA-001"] == []
        assert len([f for f in scanner.findings if f.id == "DS-001"]) == 1

    def test_ds_store_bud1_mid_body_does_not_flag(self):
        # "Bud1" appearing mid-file (not at byte 0) is not a .DS_Store
        # magic header — the file has not started with the magic bytes.
        scanner = FakeScanner(responses={
            "/.DS_Store": Resp("some preamble\x00\x00\x00\x01Bud1rest",
                               status_code=200),
        })
        assert _run_ds_store(scanner) == []

    def test_ds_store_empty_body_does_not_flag(self):
        # A 200 with an empty body has no magic bytes; must not flag.
        scanner = FakeScanner(responses={
            "/.DS_Store": Resp("", status_code=200),
        })
        assert _run_ds_store(scanner) == []

    def test_ds_store_short_body_does_not_flag(self):
        # A body shorter than 8 bytes cannot start with the full magic.
        scanner = FakeScanner(responses={
            "/.DS_Store": Resp("\x00\x00\x00\x01", status_code=200),
        })
        assert _run_ds_store(scanner) == []

    def test_ds_store_404_does_not_flag(self):
        # A non-200 response is dropped before the DS-001 branch.
        scanner = FakeScanner(responses={
            "/.DS_Store": Resp(_DS_MAGIC + "rest", status_code=404),
        })
        assert _run_ds_store(scanner) == []

    def test_ds_store_plain_text_mention_does_not_flag(self):
        # A page that merely mentions ".DS_Store" in HTML prose is not
        # a Finder metadata file and must not flag.
        scanner = FakeScanner(responses={
            "/.DS_Store": Resp(
                "<html><body>Block access to .DS_Store files.</body></html>",
                status_code=200,
            ),
        })
        assert _run_ds_store(scanner) == []

    # ------------------------------------------------------------------ #
    # GIT-003 — /.git/logs/HEAD reflog exposure                          #
    # ------------------------------------------------------------------ #

    def test_git_reflog_flags_git_003(self):
        scanner = FakeScanner(responses={
            "/.git/logs/HEAD": Resp(_REFLOG_BODY, status_code=200),
        })
        findings = _run_git_reflog(scanner)
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == HIGH
        assert f.name == "Git Reflog Exposure"
        assert f.category == "Sensitive Data Exposure"
        assert f.cwe == "CWE-540"
        assert f.url.endswith("/.git/logs/HEAD")
        # Evidence names the line count only — never SHAs, author
        # names, emails, or commit messages.
        assert "2 reflog line(s)" in f.evidence
        assert "a1b2c3d4" not in f.evidence
        assert "alice@example.com" not in f.evidence
        assert "commit (initial)" not in f.evidence

    def test_git_reflog_does_not_flag_data_001(self):
        # The GIT-003 branch returns early: a valid reflog response
        # must never also produce a DATA-001 finding.
        scanner = FakeScanner(responses={
            "/.git/logs/HEAD": Resp(_REFLOG_BODY, status_code=200),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        assert [f for f in scanner.findings if f.id == "DATA-001"] == []
        assert len([f for f in scanner.findings if f.id == "GIT-003"]) == 1

    def test_git_reflog_prose_sha_does_not_flag(self):
        # A 40-hex SHA mentioned in prose, without the full reflog
        # shape (second SHA, author, email, epoch, timezone, tab),
        # is not a reflog line.
        scanner = FakeScanner(responses={
            "/.git/logs/HEAD": Resp(
                "The latest commit is a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2 "
                "and it fixed a bug.\n",
                status_code=200,
            ),
        })
        assert _run_git_reflog(scanner) == []

    def test_git_reflog_lone_sha_line_does_not_flag(self):
        # A single 40-hex SHA alone on a line is not a reflog line.
        scanner = FakeScanner(responses={
            "/.git/logs/HEAD": Resp(
                "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2\n",
                status_code=200,
            ),
        })
        assert _run_git_reflog(scanner) == []

    def test_git_reflog_missing_tab_does_not_flag(self):
        # Two SHAs + author + email + epoch + timezone but a space
        # where the tab belongs is not a reflog line.
        scanner = FakeScanner(responses={
            "/.git/logs/HEAD": Resp(
                "0000000000000000000000000000000000000000 "
                "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2 "
                "Alice Example <alice@example.com> 1700000000 +0000 "
                "commit (initial): init\n",
                status_code=200,
            ),
        })
        assert _run_git_reflog(scanner) == []

    def test_git_reflog_404_does_not_flag(self):
        scanner = FakeScanner(responses={})
        assert _run_git_reflog(scanner) == []

    def test_git_reflog_passive_mode_gate(self):
        scanner = FakeScanner(responses={
            "/.git/logs/HEAD": Resp(_REFLOG_BODY, status_code=200),
        })
        scanner.mode = "passive"
        scanner.pages = {}
        scanner.forms = []
        ExposureModule(scanner).run()
        assert "/.git/logs/HEAD" not in scanner.probe_paths
        assert [f for f in scanner.findings if f.id == "GIT-003"] == []

    # ------------------------------------------------------------------ #
    # SVN-001 — /.svn/wc.db SQLite magic detection                       #
    # ------------------------------------------------------------------ #

    def test_svn_wcdb_sqlite_magic_flags_svn_001(self):
        body = "SQLite format 3\x00" + "x" * 100
        scanner = FakeScanner(responses={
            "/.svn/wc.db": Resp(body, status_code=200),
        })
        findings = _run_svn_wcdb(scanner)
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == HIGH
        assert f.name == "Subversion Working Copy Database Exposure"
        assert f.category == "Sensitive Data Exposure"
        assert f.cwe == "CWE-540"
        assert f.url.endswith("/.svn/wc.db")
        # Evidence states only that the magic was present — no file
        # content is reproduced.
        assert "SQLite" in f.evidence
        assert "x" * 20 not in f.evidence

    def test_svn_wcdb_does_not_flag_data_001(self):
        # The SVN-001 branch returns early: a valid wc.db response
        # must never also produce a DATA-001 finding.
        body = "SQLite format 3\x00" + "x" * 100
        scanner = FakeScanner(responses={
            "/.svn/wc.db": Resp(body, status_code=200),
        })
        module = ExposureModule(scanner)
        module._check_sensitive_files()
        assert [f for f in scanner.findings if f.id == "DATA-001"] == []
        assert len([f for f in scanner.findings if f.id == "SVN-001"]) == 1

    def test_svn_wcdb_magic_mid_body_does_not_flag(self):
        # The SQLite magic not at byte 0 is not a wc.db file.
        body = "PAD" + "SQLite format 3\x00" + "x" * 100
        scanner = FakeScanner(responses={
            "/.svn/wc.db": Resp(body, status_code=200),
        })
        assert _run_svn_wcdb(scanner) == []

    def test_svn_wcdb_plain_text_mention_does_not_flag(self):
        # A page that merely mentions SQLite in prose is not a
        # working-copy database.
        scanner = FakeScanner(responses={
            "/.svn/wc.db": Resp(
                "This page uses SQLite format 3 as its database engine.\n",
                status_code=200,
            ),
        })
        assert _run_svn_wcdb(scanner) == []

    def test_svn_wcdb_404_does_not_flag(self):
        scanner = FakeScanner(responses={})
        assert _run_svn_wcdb(scanner) == []

    def test_svn_wcdb_passive_mode_gate(self):
        body = "SQLite format 3\x00" + "x" * 100
        scanner = FakeScanner(responses={
            "/.svn/wc.db": Resp(body, status_code=200),
        })
        scanner.mode = "passive"
        scanner.pages = {}
        scanner.forms = []
        ExposureModule(scanner).run()
        assert "/.svn/wc.db" not in scanner.probe_paths
        assert [f for f in scanner.findings if f.id == "SVN-001"] == []

    def test_check_does_not_run_in_passive_mode_includes_ds_store(self):
        # Extend the existing passive-mode gate: /.DS_Store must not be
        # probed in passive mode and no DS-001 finding may appear.
        scanner = FakeScanner(responses={
            "/.git/HEAD": Resp("ref: refs/heads/main\n", status_code=200),
            "/.env": Resp("DB_PASSWORD=hunter2\nAPP_KEY=base64:abc\n",
                          status_code=200),
            "/.git/config": Resp("[core]\n\trepositoryformatversion = 0\n",
                                 status_code=200),
            "/.DS_Store": Resp(_DS_MAGIC + "rest of file", status_code=200),
        })
        scanner.mode = "passive"
        scanner.pages = {}
        scanner.forms = []
        ExposureModule(scanner).run()
        assert "/.DS_Store" not in scanner.probe_paths
        assert [f for f in scanner.findings if f.id == "DS-001"] == []

    def test_check_runs_in_active_mode_via_run(self):
        scanner = FakeScanner(responses={
            "/.git/HEAD": Resp("ref: refs/heads/main\n", status_code=200),
        })
        scanner.pages = {}
        scanner.forms = []
        ExposureModule(scanner).run()
        assert "/.git/HEAD" in scanner.probe_paths
        assert [f for f in scanner.findings if f.id == "DATA-001"]

    def test_live_end_to_end_against_local_server(self):
        import requests

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/.git/HEAD":
                    data = b"ref: refs/heads/main\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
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
            scanner = FakeScanner(root=f"http://127.0.0.1:{port}/")

            def real_request(method, url, **kwargs):
                # Drop scanner-only kwargs (quiet/allow_redirects is
                # accepted by requests; quiet is not).
                kwargs.pop("quiet", None)
                return requests.request(method, url, timeout=5, **kwargs)

            scanner._request = real_request
            findings = _run_sensitive_files(scanner)
            assert len(findings) == 1
            assert findings[0].name == "Git HEAD Disclosure"
            assert findings[0].url.endswith("/.git/HEAD")
        finally:
            server.shutdown()
            server.server_close()


class TestSensitiveDataFalsePositives:

    @staticmethod
    def _scan(text, finding_id, content_type="text/html"):
        scanner = FakeScanner(responses={})
        scanner.pages = {
            "http://x/page": Resp(
                text,
                status_code=200,
                headers={"Content-Type": content_type},
            ),
        }
        SensitiveDataModule(scanner).run()
        return [
            finding
            for finding in scanner.findings
            if finding.id == finding_id
        ]

    def test_minified_password_pattern_does_not_flag(self):
        findings = self._scan(
            'Password:"),$?{}[];"',
            "SENSDATA-007",
        )

        assert len(findings) == 0

    def test_real_swagger_bundle_snippet_does_not_flag(self):
        # Real chunk from httpbin.org swagger-ui-bundle.js: the old
        # password pattern matched this minified code as a secret value.
        findings = self._scan(
            'Password:"),$?$e.createElement("',
            "SENSDATA-007",
        )

        assert len(findings) == 0

    def test_real_hardcoded_password_still_flags(self):
        findings = self._scan(
            'password = "S3cretValue123"',
            "SENSDATA-007",
        )

        assert len(findings) == 1
        f = findings[0]
        assert f.severity == HIGH
        assert f.cwe == "CWE-798"
        assert f.confidence == "Medium"
        assert f.name == "Hardcoded Secret in Page Source"
        assert "S3cr" in f.evidence
        assert "S3cretValue123" not in f.evidence

    def test_password_placeholder_still_skipped(self):
        findings = self._scan(
            'password = "changeme"',
            "SENSDATA-007",
        )

        assert len(findings) == 0

    def test_api_key_pattern_still_flags(self):
        findings = self._scan(
            'apiKey = "AKIAIOSFODNN7EXAMPLE"',
            "SENSDATA-007",
        )

        assert len(findings) == 1
        f = findings[0]
        assert f.severity == HIGH
        assert f.cwe == "CWE-798"
        assert "AKIAIOSFODNN7EXAMPLE" not in f.evidence

    def test_json_api_email_addresses_do_not_flag(self):
        body = json.dumps([
            {"email": f"user{i}@example.com"}
            for i in range(500)
        ])

        for content_type in (
            "application/json",
            "application/json; charset=utf-8",
            "application/vnd.api+json",
            "application/problem+json",
        ):
            findings = self._scan(body, "SENSDATA-006", content_type=content_type,)
            assert len(findings) == 0, content_type

    def test_html_excessive_unique_email_addresses_still_flag(self):
        emails = [
            f"user{i}@example.com"
            for i in range(60)
        ]

        body = "<html><body>" + "<br>".join(emails) + "</body></html>"

        findings = self._scan(body, "SENSDATA-006", content_type="text/html",)

        assert len(findings) == 1
        f = findings[0]
        assert f.severity == MEDIUM
        assert f.cwe == "CWE-359"
        assert f.confidence == "Medium"
        assert f.name == "Excessive Email Address Exposure (PII)"
        assert "Found 60 email addresses" in f.evidence

    def test_email_address_threshold_remains_fifty(self):
        emails = [
            f"user{i}@example.com"
            for i in range(50)
        ]

        body = "<html><body>" + "<br>".join(emails) + "</body></html>"

        findings = self._scan(body, "SENSDATA-006", content_type="text/html",)

        assert len(findings) == 0

    def test_duplicate_email_addresses_do_not_flag(self):
        emails = [
            "user@example.com" if i % 2 == 0 else "USER@EXAMPLE.COM"
            for i in range(100)
        ]

        body = "<html><body>" + "<br>".join(emails) + "</body></html>"

        findings = self._scan(
            body,
            "SENSDATA-006",
            content_type="text/html",
        )

        assert len(findings) == 0
