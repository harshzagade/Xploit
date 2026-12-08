from __future__ import annotations

import re
import secrets
from urllib.parse import urljoin, urlparse, parse_qsl, urlencode, urlunparse

from .base import BaseModule
from ..scanner import Finding, HIGH, MEDIUM, LOW, PASSIVE


# A line of a real .env file: KEY=value, optionally `export`-prefixed,
# with optional spaces around the `=`. Comment lines (# ...) and blank
# lines never match: the line must start with the key itself.
_ENV_ASSIGNMENT_RE = re.compile(
    r"(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)\s*="
)


# One line of a real git reflog (/.git/logs/HEAD): two 40-hex SHAs, an
# author name, an email in <>, a unix epoch, a +/-HHMM timezone, then a
# tab and the message. Anchored at line start so a SHA mentioned in
# prose, or a lone SHA on a line, never matches.
_GIT_REFLOG_LINE_RE = re.compile(
    r"(?m)^[0-9a-f]{40} [0-9a-f]{40} .+ <[^>]+> \d+ [+-]\d{4}\t.+"
)


class ExposureModule(BaseModule):
    name = "Exposure & Access Control Heuristics"
    category = "Exposure"

    COMMENT_PATTERNS = (
        re.compile(r"(?i)\b(password|passwd|api[_-]?key|secret|token)\s*[:=]"),
        re.compile(r"(?i)\b(internal ip|todo:|fixme:)\b"),
        re.compile(r"\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b"),
        # Industrial Secret Patterns
        re.compile(r"(?i)AKIA[0-9A-Z]{16}"), # AWS Access Key
        re.compile(r"(?i)firebase-?[a-z0-9-]+\.firebaseio\.com"), # Firebase URL
        re.compile(r"xox[baprs]-[0-9a-zA-Z]{10,48}"), # Slack Token
        re.compile(r"(?i)AIza[0-9A-Za-z-_]{35}"), # Google API Key
        re.compile(r"(?i)sk_live_[0-9a-zA-Z]{24}"), # Stripe Secret Key
        re.compile(r"(?i)access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}"), # PayPal Token
    )
    IDOR_FIELD_NAMES = {"id", "uid", "user_id", "account_id", "order_id", "profile_id", "guid", "uuid", "key", "handle"}
    SENSITIVE_FILES = {
        # /.env is matched by the KEY=value assignment pattern, not by
        # secret-ish keywords: see _check_sensitive_target, which gives
        # it its own ENV-001 finding (CWE-540) once at least two distinct
        # assignments are present.
        "/.env": (r"(?m)^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*\s*=", "Environment File Exposure"),
        # /.env.local, /.env.production and /.env.development are matched
        # by the same KEY=value assignment pattern as /.env: see
        # _check_sensitive_target, which gives them their own ENV-002
        # finding (CWE-540) once at least two distinct assignments are
        # present.
        "/.env.local": (r"(?m)^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*\s*=", "Environment File Exposure (Variant)"),
        "/.env.production": (r"(?m)^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*\s*=", "Environment File Exposure (Variant)"),
        "/.env.development": (r"(?m)^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*\s*=", "Environment File Exposure (Variant)"),
        # /.aws/credentials is matched by the [profile] header plus the
        # aws_access_key_id line, not by the loose pattern here: see
        # _check_sensitive_target, which gives it its own AWS-001
        # finding (CWE-540) once both are present, with the key line
        # after the profile header.
        "/.aws/credentials": (r"(?m)^[ \t]*aws_access_key_id[ \t]*=", "AWS Credentials File Exposure"),
        # /.git/config is matched by the [core] section header, not by the
        # keyword pattern: see _check_sensitive_target, which gives it its
        # own GIT-002 finding (CWE-540) once a [core] section is present.
        "/.git/config": (r"(?i)(\[core\]|\[remote )", "Git Repository Metadata Exposure"),
        "/.git/HEAD": (r"(?i)\Aref:", "Git HEAD Disclosure"),
        # /.git/logs/HEAD is matched by the reflog-line shape, not by the
        # loose pattern here: see _check_sensitive_target, which gives it
        # its own GIT-003 finding (CWE-540) once at least one genuine
        # reflog line is present.
        "/.git/logs/HEAD": (r"(?m)^[0-9a-f]{40} [0-9a-f]{40} ", "Git Reflog Exposure"),
        "/.svn/entries": (r"(?i)svn:", "Subversion Metadata Exposure"),
        # /.svn/wc.db is matched by the SQLite magic bytes, not by the
        # loose pattern here: see _check_sensitive_target, which gives it
        # its own SVN-001 finding (CWE-540) once the response starts
        # with the 16-byte SQLite header.
        "/.svn/wc.db": (r"SQLite format 3", "Subversion Working Copy Database Exposure"),
        "/.dockerignore": (r"(?i)(node_modules|\.git|env)", "Docker Metadata Disclosure"),
        "/.htaccess": (r"(?i)(RewriteEngine|AuthType)", "Apache Config Disclosure"),
        "/.ssh/id_rsa": (r"(?i)PRIVATE KEY", "SSH Private Key Disclosure"),
        "/.bash_history": (r"(?i)(cd|ls|curl|mysql)", "Shell History Disclosure"),
        # /.DS_Store is matched by the Bud1 magic bytes at the start of the
        # file, not by the loose pattern here: see _check_sensitive_target,
        # which gives it its own DS-001 finding (CWE-200) when the response
        # body starts with the 00 00 00 01 42 75 64 31 header.
        "/.DS_Store": (r"(?s)\x00\x00\x00\x01\x42\x75\x64\x31|Bud1|\x00\x00\x00", "macOS Desktop Metadata Disclosure"),
        "/wp-config.php": (r"(?i)(DB_NAME|DB_PASSWORD|AUTH_KEY|SECURE_AUTH_KEY)", "WordPress Config Exposure"),
        "/config.php": (r"(?i)(\$config|database|db_password|secret)", "Application Config Exposure"),
        "/config/database.yml": (r"(?i)(adapter|database|password)", "Rails Database Config Exposure"),
        "/web.config": (r"(?i)(<configuration>|<system.webServer>)", "IIS Config Disclosure"),
        "/package.json": (r"(?i)(\"name\"|\"dependencies\"|\"scripts\")", "Node.js Project Disclosure"),
        "/composer.json": (r"(?i)(\"name\"|\"require\")", "PHP Project Disclosure"),
    }
    DEBUG_PATHS = {
        "/phpinfo.php": r"(?i)(phpinfo\(\)|PHP Version \d)",
        "/server-status": r"(?i)(Apache Server Status|Server uptime|requests currently being processed)",
        "/debug": r"(?i)(Traceback \(most recent call|stack trace|Exception in thread)",
        "/trace": r"(?i)(Traceback \(most recent call|stack trace|request headers)",
        "/actuator/env": r"(?i)(propertySources|activeProfiles|systemEnvironment)",
        "/actuator/heapdump": r"(?i)(JAVA PROFILE|HotSpot)",
        "/actuator/health": r"(?i)(\"status\"\s*:\s*\"(UP|DOWN)\")",
        "/actuator/metrics": r"(?i)(jvm_|http_server_requests)",
        "/metrics": r"(?i)(jvm_memory|http_server_requests|process_cpu)",
        "/console": r"(?i)(Groovy Web Console|H2 Console|Hawtio|terminal emulator)",
        "/jenkins/": r"(?i)(Jenkins|hudson\.model)",
    }

    def run(self) -> None:
        self._check_observed_directory_listing()
        self._check_html_comment_disclosure()
        if self.scanner.mode != PASSIVE:
            # IDOR checks fire live probe requests (original ID, then ±1, ±2),
            # so they must never run in passive mode.
            self._check_idor_indicators()
            self._check_sensitive_files()
            self._check_debug_endpoints()
            # Backup-file probes fire GET requests against per-page paths,
            # so they must never run in passive mode either.
            self._check_backup_files()

    def _check_observed_directory_listing(self) -> None:
        for url, response in self.scanner.pages.items():
            if "text/html" not in response.headers.get("Content-Type", "").lower():
                continue
            if re.search(r"(?i)<title>\s*(Index of /|Directory Listing)", response.text):
                self.add_finding(Finding(
                    id="MISCFG-002",
                    name="Directory Listing Enabled",
                    category="Security Misconfiguration",
                    severity=MEDIUM,
                    confidence="High",
                    url=url,
                    evidence="Response body looks like a web server directory listing.",
                    impact="Directory listings can expose application files, backups, source paths, and deployment metadata.",
                    remediation="Disable auto-indexing/directory listing at the web server or reverse proxy.",
                    cwe="CWE-548",
                ))

    def _check_html_comment_disclosure(self) -> None:
        seen_comment_sets: set[frozenset[str]] = set()
        for url, response in self.scanner.pages.items():
            if "text/html" not in response.headers.get("Content-Type", "").lower():
                continue
            matched_excerpts = []
            for comment in re.findall(r"<!--(.*?)-->", response.text, re.S):
                if any(pattern.search(comment) for pattern in self.COMMENT_PATTERNS):
                    matched_excerpts.append(" ".join(comment.strip().split())[:80])
            if not matched_excerpts:
                continue
            # Skip if we already reported this exact set of comments from another URL
            # (happens when the crawler stores the same response body under a redirect URL).
            key = frozenset(matched_excerpts)
            if key in seen_comment_sets:
                continue
            seen_comment_sets.add(key)
            evidence = f"{len(matched_excerpts)} sensitive comment(s) found: {matched_excerpts[0]!r}"
            self.add_finding(Finding(
                id="INFO-001",
                name="Sensitive Information in HTML Comment",
                category="Information Disclosure",
                severity=LOW,
                confidence="Medium",
                url=url,
                evidence=evidence,
                impact="Developer notes, internal addresses, or secret-like values in client-visible comments help attackers map the application.",
                remediation="Remove sensitive comments from rendered HTML and keep operational notes outside client-visible templates.",
                cwe="CWE-200",
            ))

    def _check_idor_indicators(self) -> None:
        # Active IDOR testing: for each URL/form param that looks like a numeric
        # object ID, request the original, then probe adjacent IDs (+1, -1, +2, -2).
        # A confirmed IDOR is when an adjacent ID returns a substantially different
        # successful response — meaning the server returned a different object.
        self.scanner.map_probes(self._test_idor_url, list(self.scanner.pages))
        self.scanner.map_probes(self._test_idor_form, list(self.scanner.forms))

    def _test_idor_url(self, url: str) -> None:
        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        id_param_names = self.IDOR_FIELD_NAMES | {"id", "user", "account", "order", "profile"}
        for param, value in params.items():
            if param.lower() not in {p.lower() for p in id_param_names}:
                continue
            if not str(value).isdigit():
                continue
            orig_id = int(value)
            self._probe_idor(url, param, orig_id, method="GET", base_data=None)

    def _test_idor_form(self, form) -> None:
        for name, value in form.inputs.items():
            if name.lower() not in self.IDOR_FIELD_NAMES:
                continue
            if not str(value).isdigit():
                continue
            orig_id = int(value)
            self._probe_idor(form.action, name, orig_id, method=form.method, base_data=form.inputs)

    def _probe_idor(self, url: str, param: str, orig_id: int, method: str, base_data) -> None:
        # Fetch the baseline response for the original ID first.
        orig_res = self._fetch(url, param, str(orig_id), method, base_data)
        if not orig_res or orig_res.status_code not in (200, 201):
            return
        orig_text = orig_res.text
        orig_len = len(orig_text)
        # Skip responses too short to contain meaningful object data.
        if orig_len < 100:
            return

        for delta in (1, -1, 2, -2):
            probe_id = orig_id + delta
            if probe_id <= 0:
                continue
            res = self._fetch(url, param, str(probe_id), method, base_data)
            if res is None or res.status_code not in (200, 201):
                continue
            probe_text = res.text
            probe_len = len(probe_text)

            # Skip if the response is identical to original — same object,
            # same content, no IDOR. Require both size and text to match.
            if probe_text == orig_text:
                continue

            # Skip responses that look like error/not-found pages.
            error_phrases = ["not found", "no record", "invalid", "error", "unauthorized",
                             "forbidden", "access denied", "does not exist", "404"]
            if any(p in probe_text.lower() for p in error_phrases):
                continue

            # The probe returned a different successful response — the server
            # handed over a different object without any visible auth check.
            # Show a snippet of what the probe returned as evidence.
            snippet = probe_text.strip()[:120].replace("\n", " ")
            self.add_finding(Finding(
                id="IDOR-001",
                name="Insecure Direct Object Reference (IDOR)",
                category="Broken Access Control",
                severity=MEDIUM,
                confidence="Medium",
                url=url,
                parameter=param,
                method=method,
                evidence=(
                    f"{method} {param}={orig_id} → {orig_len}B; "
                    f"{param}={probe_id} (Δ{delta:+d}) → {probe_len}B, different content: \"{snippet}\""
                ),
                trigger=f"{param}={probe_id}",
                impact="An attacker can enumerate object IDs to access other users' records, files, or account data without authorization.",
                remediation="Enforce object-level authorization on every request. Verify the authenticated user owns or has permission to access the requested object before returning it.",
                cwe="CWE-639",
            ))
            return  # One confirmed probe per param is enough

    def _fetch(self, url: str, param: str, value: str, method: str, base_data) -> object:
        if method == "GET":
            parsed = urlparse(url)
            # Merge form inputs into the query: a GET form's action URL often
            # carries no query string, so probing the bare action URL was a
            # silent no-op. Existing query pairs are kept, form inputs overlaid,
            # probed param set to the test value.
            merged = dict(parse_qsl(parsed.query, keep_blank_values=True))
            if base_data:
                merged.update({k: str(v) for k, v in base_data.items()})
            merged[param] = value
            new_url = urlunparse(parsed._replace(query=urlencode(list(merged.items()))))
            return self.scanner._request("GET", new_url)
        else:
            data = dict(base_data) if base_data else {}
            data[param] = value
            return self.scanner._request("POST", url, data=data)

    def _probe_file(self, target: str):
        """GET a sensitive-file/debug probe, following a single in-scope 30x.

        Probes use allow_redirects=False (so redirect chains and off-origin
        hops are never blindly followed), but a lone 301/302 — e.g. a server
        canonicalizing /.env — must not skip the content check entirely.
        """
        response = self.scanner._request("GET", target, allow_redirects=False)
        if response is not None and response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get("Location") or ""
            if location:
                redir = urljoin(target, location)
                if redir != target and self.scanner._in_scope(redir):
                    response = self.scanner._request("GET", redir, allow_redirects=False)
        return response

    def _check_sensitive_files(self) -> None:
        # Get a baseline for a known non-existent file to detect "soft 404" behavior
        baseline_path = f"/xploit-random-{secrets.token_hex(16)}.html"
        baseline_target = self._root_url(baseline_path)
        baseline_res = self.scanner._request("GET", baseline_target, allow_redirects=False)
        baseline_len = len(baseline_res.text) if baseline_res and baseline_res.status_code == 200 else -1

        probe_targets = []
        for path, (pattern, name) in self.SENSITIVE_FILES.items():
            target = self._root_url(path)
            if not self.scanner._in_scope(target):
                continue
            probe_targets.append((target, path, pattern, name, baseline_len))
        self.scanner.map_probes(self._check_sensitive_target, probe_targets)

    def _check_sensitive_target(self, item) -> None:
        target, path, pattern, name, baseline_len = item
        response = self._probe_file(target)
        if response is None or response.status_code != 200:
            return

        # Soft-404 guard: some apps return 200 for every path with a generic page.
        # Use a wider tolerance (500 bytes) to account for encoding differences and
        # minor template variations while still catching genuine content.
        if baseline_len > 0 and abs(len(response.text) - baseline_len) < 500:
            return

        body = response.text[:20000]
        if path == "/.env":
            # /.env gets its own finding (ENV-001, CWE-540): a real .env
            # file is KEY=value lines, so require at least two distinct
            # assignments. The old keyword pattern flagged any page that
            # merely mentioned "secret" or "token" in prose. Evidence
            # names the keys only — never the values, or the report
            # would reproduce the leak it flags.
            keys = sorted({m.group(1) for m in _ENV_ASSIGNMENT_RE.finditer(body)})
            if len(keys) < 2:
                return
            self.add_finding(Finding(
                id="ENV-001",
                name="Environment File Exposure",
                category="Sensitive Data Exposure",
                severity=HIGH,
                confidence="High",
                url=target,
                evidence=(
                    f"Accessible /.env contains {len(keys)} KEY=value "
                    f"assignments (e.g. {', '.join(keys[:3])})."
                ),
                impact="A leaked .env file hands over database credentials, API keys and application secrets.",
                remediation="Remove .env from the web root, block it at the server, and rotate every secret it contained.",
                cwe="CWE-540",
            ))
            return

        if path in {"/.env.local", "/.env.production", "/.env.development"}:
            # Variant .env files get their own finding (ENV-002, CWE-540):
            # apply the same two-distinct-assignment rule as /.env. Evidence
            # names the variant path and the keys only — never the values,
            # or the report would reproduce the leak it flags.
            keys = sorted({m.group(1) for m in _ENV_ASSIGNMENT_RE.finditer(body)})
            if len(keys) < 2:
                return
            self.add_finding(Finding(
                id="ENV-002",
                name="Environment File Exposure (Variant)",
                category="Sensitive Data Exposure",
                severity=HIGH,
                confidence="High",
                url=target,
                evidence=(
                    f"Accessible {path} contains {len(keys)} KEY=value "
                    f"assignments (e.g. {', '.join(keys[:3])})."
                ),
                impact="A leaked environment file hands over database credentials, API keys and application secrets specific to that deployment environment.",
                remediation="Remove the environment file from the web root, block .env* paths at the server, and rotate every secret it contained.",
                cwe="CWE-540",
            ))
            return

        if path == "/.aws/credentials":
            # AWS credentials files get their own finding (AWS-001, CWE-540).
            # Require both a bracketed profile header and an access key
            # assignment AFTER that header. Evidence names the profile
            # only, never the access key value, secret key value or
            # other credential material.
            profile = re.search(
                r"(?m)^[ \t]*\[([^\[\]\r\n]+)\][ \t]*\r?$",
                body,
            )
            if not profile or not profile.group(1).strip():
                return
            access_key = re.search(
                r"(?m)^[ \t]*aws_access_key_id[ \t]*=",
                body[profile.end():],
            )
            if not access_key:
                return

            self.add_finding(Finding(
                id="AWS-001",
                name="AWS Credentials File Exposure",
                category="Sensitive Data Exposure",
                severity=HIGH,
                confidence="High",
                url=target,
                evidence=(
                    f"Accessible {path} contains AWS credentials "
                    f"for profile [{profile.group(1).strip()}]."
                ),
                impact="An exposed AWS credentials file may allow unauthorized access to AWS resources, sensitive cloud data and services, depending on the permissions associated with the credentials.",
                remediation="Remove the AWS credentials file from the web root, block access to the .aws directory, revoke and rotate exposed credentials, and review AWS CloudTrail logs for unauthorized activity.",
                cwe="CWE-540",
            ))
            return

        if path == "/.git/config":
            # /.git/config gets its own finding (GIT-002, CWE-540): a real
            # git config file carries a [core] section, so require the
            # section header at the start of a line — a page that merely
            # mentions "[core]" in prose flags nothing, and a config with
            # only [remote] sections (no [core]) is not a real config
            # file. Evidence names the remote names only, never the
            # remote URLs — they may carry credentials.
            if re.search(r"(?mi)^[ \t]*\[core\]", body):
                remotes = sorted(set(re.findall(
                    r'(?mi)^[ \t]*\[remote\s+"([^"]+)"\]', body)))
                evidence = "Accessible /.git/config contains a [core] section"
                if remotes:
                    evidence += f" (remotes: {', '.join(remotes)})"
                evidence += "."
                self.add_finding(Finding(
                    id="GIT-002",
                    name="Git Config Exposure",
                    category="Sensitive Data Exposure",
                    severity=HIGH,
                    confidence="High",
                    url=target,
                    evidence=evidence,
                    impact="A leaked .git/config may expose the remote URL and repo layout even when /.git/HEAD is blocked.",
                    remediation="Remove .git from the web root, block .git paths at the server, and rotate any exposed credentials.",
                    cwe="CWE-540",
                ))
            return

        if path == "/.git/logs/HEAD":
            # /.git/logs/HEAD gets its own finding (GIT-003, CWE-540): a
            # real reflog is lines of two 40-hex SHAs + author + email +
            # epoch + timezone + tab + message. Require at least one
            # well-formed line — a page that merely mentions a SHA in
            # prose, or a lone SHA on a line, flags nothing. Evidence
            # names the line count only — never SHAs, author names,
            # emails, or commit messages, or the report would reproduce
            # the leak it flags.
            reflog_lines = _GIT_REFLOG_LINE_RE.findall(body)
            if reflog_lines:
                self.add_finding(Finding(
                    id="GIT-003",
                    name="Git Reflog Exposure",
                    category="Sensitive Data Exposure",
                    severity=HIGH,
                    confidence="High",
                    url=target,
                    evidence=(
                        f"Accessible /.git/logs/HEAD contains "
                        f"{len(reflog_lines)} reflog line(s) exposing "
                        f"commit history."
                    ),
                    impact="A leaked reflog exposes commit history (SHAs, authors, timestamps and messages) even when /.git/HEAD and /.git/config are blocked, letting an attacker reconstruct repository history and target objects.",
                    remediation="Remove .git from the web root, block .git paths at the server, and rotate any exposed credentials.",
                    cwe="CWE-540",
                ))
            return

        if path == "/.svn/wc.db":
            # /.svn/wc.db gets its own finding (SVN-001, CWE-540): a real
            # Subversion working-copy database is a SQLite file, so
            # require the 16-byte SQLite magic at the start of the raw
            # bytes — a page that merely mentions SQLite in prose, or a
            # body with the magic mid-file, flags nothing. Evidence
            # states only that the magic was present; no file content
            # is ever reproduced.
            if response.content[:16] == b"SQLite format 3\x00":
                self.add_finding(Finding(
                    id="SVN-001",
                    name="Subversion Working Copy Database Exposure",
                    category="Sensitive Data Exposure",
                    severity=HIGH,
                    confidence="High",
                    url=target,
                    evidence="Accessible /.svn/wc.db starts with the SQLite magic — a Subversion working-copy database file.",
                    impact="A leaked wc.db lists every versioned file (paths, repository URLs and checksums) and can expose repository layout and internal paths.",
                    remediation="Remove .svn from the web root, block .svn paths at the server, and treat the repository layout as disclosed.",
                    cwe="CWE-540",
                ))
            return

        if path == "/.DS_Store":
            # /.DS_Store gets its own finding (DS-001, CWE-200): a real
            # .DS_Store file starts with the 8-byte Bud1 magic header
            # (00 00 00 01 42 75 64 31). The old pattern's \x00\x00\x00
            # alternative matches any page containing three NUL bytes,
            # which would fire on binary assets unrelated to Finder
            # metadata. Use response.content (bytes) so encoding
            # variations in response.text cannot mask the magic.
            if response.content[:8] == b"\x00\x00\x00\x01\x42\x75\x64\x31":
                self.add_finding(Finding(
                    id="DS-001",
                    name=".DS_Store File Exposure",
                    category="Sensitive Data Exposure",
                    severity=LOW,
                    confidence="High",
                    url=target,
                    evidence="Accessible /.DS_Store starts with the Bud1 magic — a macOS Finder metadata file.",
                    impact="A leaked .DS_Store file discloses directory contents and filenames from the developer's workstation, aiding targeted path enumeration.",
                    remediation="Remove .DS_Store files from the web root, add them to .gitignore, and block access at the server (e.g. deny all in Nginx/Apache location rules).",
                    cwe="CWE-200",
                ))
            return

        if re.search(pattern, body):
            self.add_finding(Finding(
                id="DATA-001",
                name=name,
                category="Sensitive Data Exposure",
                severity=HIGH,
                confidence="High",
                url=target,
                evidence=f"Accessible {path} matched sensitive configuration signatures.",
                impact="Public configuration files can disclose credentials, repository metadata, or application secrets.",
                remediation="Remove the file from the web root, block sensitive paths at the server, and rotate any exposed secrets.",
                cwe="CWE-200",
            ))

    def _check_backup_files(self) -> None:
        # For each crawled page, probe the three common editor/backup variants
        # of its path (.bak, ~, .old).  These copies are often left in the
        # web root accidentally and can expose source code, credentials, or
        # configuration that the live page never reveals in rendered form.
        #
        # A fresh soft-404 baseline is taken here (not shared with
        # _check_sensitive_files) so this method can be called independently
        # and so its baseline path is unrelated to the sensitive-file probes.
        baseline_path = f"/xploit-random-{secrets.token_hex(16)}.html"
        baseline_target = self._root_url(baseline_path)
        baseline_res = self.scanner._request("GET", baseline_target, allow_redirects=False)
        baseline_len = (
            len(baseline_res.text)
            if baseline_res and baseline_res.status_code == 200
            else -1
        )

        probe_targets = []
        seen_paths: set[str] = set()
        for page_url in self.scanner.pages:
            parsed = urlparse(page_url)
            path = parsed.path  # strip query string and fragment

            # Directory URLs have no file to back up; skip empty paths too.
            if not path or path.endswith("/"):
                continue

            # Several crawled URLs can share one path (?id=1 vs ?id=2);
            # probe each backup variant once.
            if path in seen_paths:
                continue
            seen_paths.add(path)

            for suffix in (".bak", "~", ".old"):
                backup_path = path + suffix
                backup_url = self._root_url(backup_path)
                if not self.scanner._in_scope(backup_url):
                    continue
                probe_targets.append((backup_url, path, backup_path, baseline_len))

        self.scanner.map_probes(self._check_backup_target, probe_targets)

    def _check_backup_target(self, item) -> None:
        backup_url, original_path, backup_path, baseline_len = item
        response = self._probe_file(backup_url)
        if response is None or response.status_code != 200:
            return

        # Soft-404 guard: an app that serves a generic 200 page for every path
        # would otherwise flood the report with false positives.  Use the same
        # 500-byte tolerance as _check_sensitive_files.
        if baseline_len > 0 and abs(len(response.text) - baseline_len) < 500:
            return

        # Evidence names the backup path and the page it was derived from so
        # the analyst can correlate the finding without reading the body — the
        # body is never reproduced to avoid echoing credentials or source.
        self.add_finding(Finding(
            id="BAK-001",
            name="Backup File Exposure",
            category="Sensitive Data Exposure",
            severity=MEDIUM,
            confidence="High",
            url=backup_url,
            evidence=(
                f"Accessible backup copy {backup_path} of crawled page "
                f"{original_path}."
            ),
            impact=(
                "Editor and backup copies of live pages can leak source code, "
                "credentials, or configuration that the rendered page never exposes."
            ),
            remediation=(
                "Remove backup files from the web root and block .bak, ~, and "
                ".old suffixes at the server or reverse proxy."
            ),
            cwe="CWE-540",
        ))

    def _check_debug_endpoints(self) -> None:
        # Similar logic for debug endpoints
        baseline_path = f"/xploit-random-{secrets.token_hex(16)}.html"
        baseline_target = self._root_url(baseline_path)
        baseline_res = self.scanner._request("GET", baseline_target, allow_redirects=False)
        baseline_len = len(baseline_res.text) if baseline_res and baseline_res.status_code == 200 else -1

        probe_targets = []
        for path, pattern in self.DEBUG_PATHS.items():
            target = self._root_url(path)
            if not self.scanner._in_scope(target):
                continue
            probe_targets.append((target, path, pattern, baseline_len))
        self.scanner.map_probes(self._check_debug_target, probe_targets)

    def _check_debug_target(self, item) -> None:
        target, path, pattern, baseline_len = item
        response = self._probe_file(target)
        if response is None or response.status_code != 200:
            return

        if baseline_len > 0 and abs(len(response.text) - baseline_len) < 500:
            return

        if re.search(pattern, response.text[:20000]):
            self.add_finding(Finding(
                id="MISCFG-003",
                name="Exposed Diagnostic Endpoint",
                category="Security Misconfiguration",
                severity=HIGH,
                confidence="High",
                url=target,
                evidence=f"Diagnostic path {path} returned matching debug or runtime content.",
                impact="Diagnostic endpoints can disclose secrets, runtime state, stack traces, or operational details.",
                remediation="Disable public diagnostic endpoints or restrict them to authenticated administrators on trusted networks.",
                cwe="CWE-200",
            ))

    def _root_url(self, path: str) -> str:
        parsed = urlparse(self.scanner.root)
        origin = f"{parsed.scheme}://{parsed.netloc}/"
        return urljoin(origin, path.lstrip("/"))
