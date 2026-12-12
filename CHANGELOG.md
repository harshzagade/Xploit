# Changelog

## Unreleased

### Added
- **X-Frame-Options ALLOW-FROM audit (XFO-002, LOW, CWE-693):** Extended the existing clickjacking check to identify root responses relying on the deprecated and browser-ignored `X-Frame-Options: ALLOW-FROM` value, which provides no effective framing protection in modern browsers. Normalizes response header names case-insensitively, accepts surrounding whitespace and case variations in ALLOW-FROM (token boundary required, so ALLOW-FROMX does not match), and quotes the header value in evidence capped at 200 characters. Parses CSP `frame-ancestors` as an actual directive rather than using substring matching, so reporting endpoints or unrelated directive values cannot suppress findings, and an empty frame-ancestors directive suppresses nothing. An enforced frame-ancestors directive suppresses XFO-002 because it provides modern framing control, while Report-Only frame-ancestors does not. Preserves CLK-001 (MEDIUM, CWE-1021) for root responses with neither X-Frame-Options nor frame-ancestors, and ensures CLK-001 and XFO-002 never co-fire. DENY, SAMEORIGIN, frame-ancestors-only responses, unsupported X-Frame-Options values, and missing root responses produce no finding from this check. Added regression coverage in `tests/test_xfo_allow_from.py`. Version 1.66.0 -> 1.67.0.
- **CSP object-src/base-uri audit (CSP-004, LOW, CWE-693):** Added a passive audit of enforced Content Security Policy headers on HTML responses, reporting hosts where neither the effective object-src nor an explicit base-uri is restrictive, so plugin/object injection and base-tag hijacking stay open while script-src is locked down. Resolves object-src through default-src only when object-src is absent or empty, while base-uri has no fallback. Treats non-empty source lists containing exclusively 'none' and/or 'self' as restrictive, with case-insensitive directive names and quoted keywords only (unquoted none/self are hostnames in CSP, not restrictions). Suppresses findings when either directive provides protection and excludes absent or empty CSP headers, Report-Only policies, non-HTML responses, and missing responses. Groups affected pages into one finding per host, including both restriction failures, affected page counts, and up to five sample paths without exposing the complete CSP header. Requires no additional HTTP requests or response body inspection. Added regression coverage in `tests/test_csp_object_base.py`. Version 1.65.0 -> 1.66.0.
- **security.txt Expires staleness (SECTXT-002, INFO, CWE-200):** `GeneralModule._check_security_txt()` now also checks whether the `Expires` field in a published `/.well-known/security.txt` is in the past and, if so, fires SECTXT-002 in addition to SECTXT-001. RFC 9116 says consumers should ignore an expired security.txt, so an expired file means the disclosure channel is effectively dead and reports may go nowhere. Gate: same as SECTXT-001 — fires only on HTTP 200 with a `Contact:` field present; reuses the single GET already made (no second request). Negatives: missing `Expires` field, unparseable value, future date, absent `Contact:`, non-200 / missing file, and passive mode all suppress the finding. Date-only `YYYY-MM-DD` values are treated as UTC midnight; the trailing-Z shorthand is normalised for Python 3.10 compatibility. Eleven test cases in `tests/test_security_txt_expires.py` cover all branches. Version 1.64.0 -> 1.65.0.
- **XSS JSON reflection false-positive suppression:** `_check_json` no longer reports XSS-003 when the response declares `application/json` or a structured `+json` media type. Static reflection alone does not establish a vulnerable client-side sink. Existing reflected and stored XSS detection remains unchanged. Added regression coverage for JSON media types and live JSON reflection. Version 1.63.0 -> 1.64.0.
- **SENSDATA-007 password-pattern follow-up fix (HIGH, CWE-798):** Restricted the password-pattern value to token characters only (letters, digits and common secret characters). The alphanumeric-count guard from the first fix was not enough: minified JavaScript code is mostly letters and digits, so the Swagger UI bundle still matched with values like `),$?$e.createElement(`. The tightened pattern matches zero times in the real bundle while still flagging genuine passwords, including ones with special characters. One regression test uses the real bundle snippet. Version 1.62.0 -> 1.63.0.
- **HTTP/HTTPS crawler scope fix:** Treat HTTP and HTTPS URLs with matching normalized hosts and ports as the same site, allowing crawling and redirect following to continue when a website upgrades HTTP requests to HTTPS. Different hosts, mismatched normalized ports, unsupported schemes and unparseable URLs remain out of scope. Updated the existing same-origin regression assertion and added six test methods covering both scheme directions, matching explicit ports, mismatched ports, different hosts and unsupported schemes. Version 1.61.0 -> 1.62.0.
- **SENSDATA-006 excessive email exposure false-positive fix (MEDIUM, CWE-359):** Count unique email addresses case-insensitively and exclude JSON responses, including structured `+json` media types, from excessive email exposure detection. The existing threshold of more than 50 unique addresses remains unchanged for non-JSON responses. Four regression tests cover JSON API responses, genuine HTML exposure, the threshold boundary and case-insensitive duplicate addresses. JSON API PII exposure requires a separate authentication-aware check. Version 1.60.0 -> 1.61.0.
- **SENSDATA-007 hardcoded secret false-positive fix (HIGH, CWE-798):** Require captured secret values to contain at least six alphanumeric characters across all five hardcoded-secret patterns, preventing punctuation-only matches in minified JavaScript libraries such as Swagger UI. Existing placeholder filtering, severity, confidence and evidence masking remain unchanged. Four regression tests cover minified punctuation, genuine passwords, placeholder values and API key detection. Version 1.59.0 -> 1.60.0.
- AWS credentials file exposure probe:
  `ExposureModule._check_sensitive_files()` now gives /.aws/credentials its own finding (AWS-001, HIGH, CWE-540) instead of the generic DATA-001. A real credentials file carries a bracketed profile header ([default], [myprofile]) with an `aws_access_key_id` line after it, so the probe requires both, with the key line after the header — a page that merely mentions AWS keys in prose, or a section with no key line, flags nothing. Evidence names the profile only — never the key value, so the report does not reproduce the leak it flags. New tests in tests/test_sensitive_files.py cover: a default and a non-default profile flag AWS-001 (HIGH, CWE-540, URL ending /.aws/credentials); prose, a section without a key, a key before any profile, a 404 and passive mode do not flag. Version 1.58.0 -> 1.59.0.
- Environment file variant exposure probe:
  `ExposureModule._check_sensitive_files()` now gives /.env.local, /.env.production and /.env.development their own finding (ENV-002, HIGH, CWE-540) instead of the generic DATA-001, applying the same two-distinct-KEY=value-assignment rule as ENV-001. Evidence names the variant path and the keys only — never the values, so the report does not reproduce the leak it flags. New tests in tests/test_sensitive_files.py cover: each variant flags ENV-002 (HIGH, CWE-540, URL ending in the variant path); a single assignment, a prose mention and a soft-404 response do not flag; passive-mode gate (no probe sent, no finding). Version 1.57.0 -> 1.58.0.
- Subversion working-copy database exposure probe:
  `ExposureModule._check_sensitive_files()` now gives /.svn/wc.db its own
  finding (SVN-001, HIGH, CWE-540) instead of the generic DATA-001. A real
  wc.db file is a SQLite database, so the probe checks
  `response.content[:16]` (bytes, not text) against the 16-byte SQLite
  magic (`SQLite format 3` + NUL) — a body with the magic mid-file, or a
  page that merely mentions SQLite in prose, flags nothing. Evidence
  states only that the magic was present; no file content is reproduced.
  The SVN-001 branch returns before the generic DATA-001 fall-through so
  a wc.db response never produces both. New tests in
  tests/test_sensitive_files.py cover: a body starting with the magic
  flags SVN-001 (HIGH, CWE-540, URL ending /.svn/wc.db); no DATA-001 on
  a valid wc.db; magic mid-body, prose mention and 404 do not flag;
  passive-mode gate (no probe sent, no finding). Version 1.56.0 -> 1.57.0.
- Git reflog exposure probe: `ExposureModule._check_sensitive_files()` now
  gives /.git/logs/HEAD its own finding (GIT-003, HIGH, CWE-540) instead of
  the generic DATA-001. A real reflog line is two 40-hex SHAs followed by an
  author name, an email in <>, a unix epoch, a +/-HHMM timezone and a
  tab-separated message, so the probe requires at least one line matching
  that full shape (module-level `_GIT_REFLOG_LINE_RE`, anchored at line
  start) — a SHA mentioned in prose, a lone SHA on a line, or a line with a
  space where the tab belongs flags nothing. Evidence names only the count
  of matching reflog lines; SHAs, author names, emails and commit messages
  are never reproduced. The GIT-003 branch returns before the generic
  DATA-001 fall-through so a reflog response never produces both. New
  tests in tests/test_sensitive_files.py cover: a two-line reflog flags
  GIT-003 (HIGH, CWE-540, URL ending /.git/logs/HEAD, evidence with the
  line count and no leaked details); no DATA-001 on a valid reflog;
  prose SHA, lone SHA line and missing-tab line do not flag; 404 does not
  flag; passive-mode gate (no probe sent, no finding). Version 1.55.0 -> 1.56.0.
- Backup-file probe: `ExposureModule._check_backup_files()` probes `.bak`, `~`
  and `.old` variants of every crawled page path and flags a 200 response as
  BAK-001 (MEDIUM, CWE-540, "Backup File Exposure").  Editor and backup copies
  of live pages can leak source code, credentials, or configuration that the
  rendered page never exposes.  The method strips the query string from each
  crawled URL before constructing backup variants (via `urlparse`), skips
  directory paths ending in `/` and empty paths, and probes each distinct
  path once even when several crawled URLs share it (?id=1 vs ?id=2). It
  applies the same soft-404
  baseline guard (500-byte tolerance) as `_check_sensitive_files`, and
  dispatches through `map_probes` so the probes respect `--threads`.  Evidence
  names the backup path and the original page it was derived from — no body
  content is reproduced.  The method is called from `run()` alongside
  `_check_sensitive_files()` and is gated the same way (never fires in passive
  mode).  New file `tests/test_backup_file_probe.py` covers: `.bak` flags
  BAK-001 with the backup URL, MEDIUM severity, and CWE-540; `~` flags
  BAK-001; `.old` flags BAK-001; all three variants 404 → no findings; soft-404
  baseline suppression; 403 → no finding; query-string stripping (bare path
  probed); directory URL skipped; passive-mode gate (no probes sent); live
  end-to-end test against a local `ThreadingHTTPServer` fixture where
  `/app.php.bak` returns 200 and BAK-001 fires.  Version 1.54.0 -> 1.55.0.
- Unsigned JWT detection: `SensitiveDataModule._check_response()` now inspects
  JWT-shaped tokens in page source for an unsigned (`alg: none`) header and
  fires a second finding, SENSDATA-010 (HIGH, CWE-327), when the first
  segment base64url-decodes to a JSON object whose `alg` value equals `"none"`
  (case-insensitive — the RFC is case-sensitive but libraries that fail open are
  not, so both `"None"` and `"NONE"` count; a non-string `alg` is skipped, never
  crashed on). The check scans with its own pattern, not SENSDATA-008's:
  canonical alg=none tokens carry an EMPTY signature segment
  (`header.payload.`), which JWT_PATTERN never matches since it needs 10+
  chars per segment. A module-level helper `_decode_jwt_header(token)` does
  the decode and returns `None` on any malformed input, so bad base64,
  non-JSON, or non-object headers never raise. The evidence names the
  algorithm only — no fragment of the token appears in the report. At most
  one SENSDATA-010 fires per page (break after the first unsigned token).
  `import base64` and `import json` added at the top of `sensitive_data.py`.
  New file `tests/test_unsigned_jwt.py` covers: empty-signature unsigned JWT
  flags SENSDATA-010 (and not SENSDATA-008, whose pattern needs three full
  segments); an unsigned JWT with a dummy signature flags both findings;
  signed HS256 JWT flags SENSDATA-008 but not SENSDATA-010; malformed header
  segment flags SENSDATA-008 but not SENSDATA-010 and does not raise; a
  non-string `alg` does not raise; page with no JWT flags neither;
  `_decode_jwt_header` unit tests (valid header returns the dict; garbage
  returns None). Version 1.53.0 -> 1.54.0.
- .DS_Store exposure probe: `ExposureModule._check_sensitive_files()` now
  gives /.DS_Store its own finding (DS-001, LOW, CWE-200) instead of the
  generic DATA-001. A real .DS_Store file starts with the 8-byte Bud1 magic
  header (`00 00 00 01 42 75 64 31`), so the probe checks
  `response.content[:8]` (bytes, not text) against that exact sequence —
  the old pattern's `\x00\x00\x00` alternative would have matched any page
  containing three NUL bytes, and a body where "Bud1" appears mid-file does
  not start with the magic. The DS-001 branch returns before the generic
  DATA-001 fall-through so a .DS_Store response never produces both.
  Evidence states the Bud1 magic was present; impact names directory-content
  and filename disclosure; remediation covers both removing the file and
  blocking it at the server. `tests/test_sensitive_files.py` covers the
  flag/no-flag cases (magic at start, mid-body Bud1, empty/short body, 404,
  plain-text mention) and the passive-mode gate. Version 1.52.0 -> 1.53.0.
- Git config exposure probe: `ExposureModule._check_sensitive_files()` now
  flags an accessible /.git/config whose body contains a `[core]` section
  header at the start of a line as its own HIGH finding (GIT-002,
  CWE-540) — the config leaks the remote URL and repo layout even when
  /.git/HEAD is blocked. The evidence names the remote names only, never
  the remote URLs (they may carry credentials); a body with only
  [remote] sections, or a page that merely mentions "[core]" in prose,
  flags nothing. `tests/test_sensitive_files.py` covers the flag/no-flag
  cases, the evidence redaction, case-insensitivity, and the passive-mode
  gate. Version 1.51.0 -> 1.52.0.
- Permissions-Policy wildcard audit: `GeneralModule._check_headers()` now
  flags a root page whose Permissions-Policy grants `camera`, `microphone`
  or `geolocation` to any origin (`*`) as one LOW finding (PP-002,
  CWE-693) — any embedded document can then use those features without
  restriction. The allowlist is parsed in both forms (parenthesized
  `camera=(self *)` and the bare legacy `camera=*`); empty allowlists
  (`camera=()`) and origin-restricted ones (`camera=(self)`) flag nothing,
  a wildcard on another feature (e.g. `payment=*`) flags nothing, and a
  missing header stays HDR-PP's case. Not scheme-gated.
  `tests/test_permissions_policy_wildcard.py` covers the flag/no-flag
  cases, the multi-feature collapse to one finding, case-insensitivity,
  and the HTTPS root. Version 1.50.0 -> 1.51.0.
- Referrer-Policy unsafe value audit: `GeneralModule._check_headers()` now
  flags a root page whose effective Referrer-Policy is `unsafe-url` as one
  LOW finding (RP-002, CWE-200) — the full URL, query string included, is
  sent as the Referer header to any origin. The header takes a
  comma-separated fallback list and the browser uses the last token it
  recognizes, so "no-referrer, unsafe-url" flags while "unsafe-url,
  no-referrer" does not, and a value with no recognized token flags
  nothing. A missing header stays HDR-RP's case. Not scheme-gated.
  `tests/test_referrer_policy_unsafe.py` covers the flag/no-flag cases,
  the fallback-list order cases, case-insensitivity, and the HTTPS root.
  Version 1.49.0 -> 1.50.0.
- X-XSS-Protection disabled audit: `GeneralModule._check_headers()` now
  flags a root page sending `X-XSS-Protection: 0` as one LOW finding
  (XSS-004, CWE-693) — the site has explicitly switched off the
  browser's reflected-XSS filter. A value of 1 (with or without
  mode=block) flags nothing, and a missing header flags nothing since
  the header is deprecated and its absence is the modern default; the
  first directive decides, so "0; ..." still flags. Not scheme-gated.
  `tests/test_xss_protection_disabled.py` covers the flag/no-flag
  cases, the directive-with-extras case, and the HTTPS root.
  Version 1.48.0 -> 1.49.0.
- COOP/COEP/CORP missing-header checks: `GeneralModule._check_headers()`
  now flags a root page missing `Cross-Origin-Opener-Policy`
  (HDR-COOP), `Cross-Origin-Embedder-Policy` (HDR-COEP) or
  `Cross-Origin-Resource-Policy` (HDR-CORP) as one INFO finding each
  (CWE-693), mirroring the existing HDR-RP/HDR-PP checks. Each finding
  carries its own impact text (shared browsing context group, blocked
  cross-origin isolation, unguarded resource embedding). A present
  header flags nothing, and the checks are independent of each other.
  `tests/test_coop_coep_corp_headers.py` covers the flag/no-flag
  cases, per-header independence, case-insensitive header names, and
  the bare-root page alongside the established header findings.
  Version 1.47.0 -> 1.48.0.
- HSTS max-age audit: `GeneralModule._check_headers()` now flags an
  HTTPS root that sends Strict-Transport-Security with max-age under
  6 months (15552000 seconds) or without includeSubDomains as one LOW
  finding (HDR-HSTS-002, CWE-319), alongside the existing HDR-HSTS
  missing-header check. A missing or unparseable max-age flags too,
  since it cannot be trusted to pin anything; max-age=0 (pin cleared)
  is the weakest value and flags as well. The evidence names the raw
  header value and each reason, so both weaknesses show in one
  finding when both are present. HTTPS-gated like HDR-HSTS: an HTTP
  root flags nothing. `tests/test_hsts_weak.py` covers the flag/no-flag
  cases, the both-reasons case, and the HTTP gate. Version 1.46.0 ->
  1.47.0.
- CSP report-only audit: `GeneralModule._check_headers()` now flags a
  root page that sends only Content-Security-Policy-Report-Only, with
  no enforced Content-Security-Policy header, as one INFO finding
  (CSP-003, CWE-693). A report-only policy is never enforced, so the
  site has no CSP in practice; the absent enforced header still flags
  HDR-CSP as well, and the two findings say different things (no
  enforced policy exists vs the only policy present merely reports).
  An enforced policy alongside Report-Only, or neither header, flags
  nothing. `tests/test_csp_report_only.py` covers the flag/no-flag
  cases and the HTTP/HTTPS behaviour. Version 1.45.0 -> 1.46.0.
- OpenAPI/Swagger spec exposure probe: `GeneralModule._check_openapi_exposure()`
  now GETs /openapi.json and /swagger.json and flags a 200 whose body
  parses as JSON carrying an "openapi" or "swagger" string field as one
  INFO finding per live spec (API-001, CWE-200). The evidence names the
  spec version and path count, so the analyst can see how much surface
  is documented; a missing file, non-200 answer, non-JSON body, or JSON
  without the field flags nothing. Non-passive only — it fetches URLs
  outside the crawl, like the GraphQL probe. `tests/test_openapi_exposure.py`
  covers the flag/no-flag cases, the both-specs case, the passive-mode
  gate, and a live end-to-end run against a local fixture server.
  Version 1.43.0 -> 1.44.0.
- Sensitive values in query strings: `GeneralModule._check_sensitive_query_params()`
  now flags crawled URLs carrying a password, API key, secret, token or
  session id in the query string as one MEDIUM finding per (host,
  parameter) (SENSURL-001, CWE-598). Matching is by parameter-name stem
  (`db_password` and `user-token` match; `bypass`, `compass`, `sort_key`
  and a bare `key` do not), empty values are not leaks, and both the
  finding URL and the evidence are redacted so the report never
  reproduces the value it flags. Passive — only crawled URLs are
  inspected. `tests/test_sensitive_query_params.py` covers the
  flag/no-flag cases, grouping, redaction and the no-requests property.
  Version 1.42.0 -> 1.43.0.
- /.env exposure probe: `ExposureModule._check_sensitive_target()` now
  gives /.env its own finding (ENV-001, HIGH, CWE-540) instead of the
  generic DATA-001. A real .env file is KEY=value lines, so the probe
  requires at least two distinct assignments (`export`-prefixed and
  empty values count; `#` comments do not) — the old keyword pattern
  flagged any page that merely mentioned "secret" or "token" in prose.
  Evidence names the keys only, never the values, so the report does
  not reproduce the leak it flags. `tests/test_sensitive_files.py`
  covers the flag/no-flag cases and the passive-mode gate.
  Version 1.41.0 -> 1.42.0.
- /.git/HEAD exposure fix: `ExposureModule.SENSITIVE_FILES` probed the
  lowercase /.git/head with an unanchored `ref:` pattern, so it missed
  the file on case-sensitive servers and could match "ref:" buried in
  prose. The probe now asks for the real /.git/HEAD path and anchors
  the pattern to the start of the body (`\Aref:`); the finding stays
  DATA-001 "Git HEAD Disclosure" (HIGH, CWE-200) — no duplicate
  finding. `tests/test_sensitive_files.py` is the first test coverage
  for the sensitive-files probe: the uppercase path, the case-sensitive
  server gap, the anchored pattern, the passive-mode gate, and a live
  end-to-end run against a local fixture server. Version 1.40.0 ->
  1.41.0.
- GraphQL introspection probe: `GeneralModule._check_graphql_introspection()`
  now POSTs an `__schema` introspection query to /graphql and flags a
  200 whose body parses as JSON carrying data.__schema as one MEDIUM
  finding per host (GQL-001, CWE-200), with the exposed type count in
  the evidence — a live introspection endpoint hands over the whole API
  schema. An errors-only answer, a non-JSON body, a response without
  __schema, or a non-200 status flags nothing. No replayable proof is
  attached: a --retest replay cannot reproduce the JSON POST body.
  `tests/test_graphql_introspection.py` covers the flag/no-flag cases,
  the probe shape, the passive-mode gate, and a live end-to-end run
  against a local GraphQL fixture server. Version 1.39.0 -> 1.40.0.
- CSP 'unsafe-eval' audit: `GeneralModule._check_csp_unsafe_eval()`
  now flags pages whose effective script-src (falling back to
  default-src) allows 'unsafe-eval' as one MEDIUM finding per host
  (CSP-002, CWE-693), because eval() / new Function() / string
  setTimeout() turn a single string-sink injection into code execution
  even when inline scripts are nonce-gated. Unlike 'unsafe-inline', a
  nonce or hash token does NOT neutralize 'unsafe-eval' — browsers
  evaluate the two keywords independently — so nonce-gated policies
  that still list it are flagged. A page is flagged only when it
  actually contains a <script> (inline or external, since eval is
  callable from any script); a policy with no script-src or
  default-src stays CSP-001's case, and pages without a CSP header
  stay HDR-CSP's. Passive — only pages already crawled are inspected.
  `tests/test_csp_unsafe_eval.py` covers the flag/no-flag cases, the
  nonce-still-flags distinction, the default-src fallback, per-host
  grouping, and the passive-mode run. Version 1.38.0 -> 1.39.0.
- Directory listing detection: `GeneralModule._check_directory_listing()`
  now flags crawled pages whose body is an autoindex listing as one LOW
  finding per host (DIRLIST-001, CWE-548), listing up to five URLs.
  Apache mod_autoindex and nginx autoindex both emit "<title>Index of
  /path</title>" and "<h1>Index of /path</h1>", and both markers are
  required, so a page merely discussing listings in prose flags nothing.
  Passive — only pages already crawled are inspected. `tests/
  test_directory_listing.py` covers Apache/nginx bodies, the
  title-only/h1-only/prose no-flag cases, per-host grouping, and the
  passive-mode run. Version 1.37.0 -> 1.38.0.
- TLS 1.0/1.1 support audit: `GeneralModule._check_tls_old_versions()`
  now probes a handshake pinned to each deprecated version and flags the
  host once as one MEDIUM finding (TLS-002, CWE-327) when it accepts
  either. The probe pins minimum == maximum to the version under test
  over an unverified context (the certificate is never trusted, no
  application data is sent) and drops the client to SECLEVEL=0 first,
  because OpenSSL 3 at SECLEVEL=2 refuses to even offer TLS 1.0/1.1 —
  without that the check could never fire on Debian/Ubuntu hosts. A
  server that refuses both versions, an HTTP target, or a failed probe
  flags nothing. `tests/test_tls_old_versions.py` covers the flag/no-flag
  cases, per-version evidence, the passive-mode gate, and live
  end-to-end checks against a TLS 1.0 server (flagged) and a TLS 1.2
  server (not flagged). Version 1.36.0 -> 1.37.0.
- JWT in URL detection: `GeneralModule._check_jwt_in_url()` now flags a
  JWT carried in a query string or a Location header as one MEDIUM
  finding per (host, parameter) (JWT-001, CWE-598). A candidate must be
  three base64url segments of 4+ chars AND decode to a header carrying
  "alg", so random three-part tokens and version strings flag nothing;
  the evidence names the algorithm, never the token, and the URL stored
  on the finding is redacted so the report does not reproduce the leak.
  `tests/test_jwt_in_url.py` covers the flag/no-flag cases, per-param
  grouping, and the passive-mode run, plus a live end-to-end check
  against a fixture server serving a JWT link and a JWT redirect.
  Version 1.35.0 -> 1.36.0.
- X-HTTP-Method-Override test: `GeneralModule._check_method_override()`
  now sends a control POST and one override POST per method (PUT, DELETE)
  to the root URL and flags the server as one MEDIUM finding (MTHD-001,
  CWE-650) when the override response differs from the control in status
  AND either names the overridden method (word-boundary match, so
  "INPUT" cannot fake it) or reaches a 2xx answer the control did not —
  so a header-echo page or a server that ignores the header flags
  nothing. `tests/test_method_override.py` covers the flag/no-flag cases,
  both-methods-honored, the 201-vs-200 case, the echo-page case, and the
  passive-mode gate, plus a live end-to-end check against a fixture
  server that honors the override (flagged) and one that ignores it
  (not flagged). Version 1.34.0 -> 1.35.0.
- Response cacheability audit: `GeneralModule._check_cacheability()` now
  flags a sensitive page served with a cacheable response as one LOW
  finding (CACHE-001, CWE-524). A page is sensitive when it sets a
  session cookie or its path names account-like surface (account,
  checkout, profile, ...); it is cacheable when Cache-Control says
  `public`, or carries none of private / no-store / no-cache. A shared
  cache may then serve one user's authenticated page to the next visitor.
  Non-sensitive pages and properly private responses flag nothing.
  `tests/test_cacheability.py` covers the flag/no-flag cases, the
  public-beats-private case, cookie-value-must-not-fake-sensitive, and
  per-page dedup. Version 1.33.0 -> 1.34.0.
- Cookie __Host- / __Secure- prefix audit: `GeneralModule._check_session_cookies()`
  now flags a session cookie set over HTTPS without the `__Host-` or
  `__Secure-` prefix as one LOW finding (COOK-004, CWE-1004), and flags a
  prefixed cookie that breaks the prefix rules — `__Secure-` without
  Secure, or `__Host-` without Secure, with a Domain attribute, or with
  Path other than `/` — since browsers silently reject such cookies.
  Correctly prefixed cookies, non-session cookies and HTTP pages flag
  nothing. `tests/test_cookie_prefix.py` covers the flag/no-flag cases,
  each prefix rule separately, case-insensitive prefix matching, the
  cookie-value-must-not-fake-a-flag case, and per-name dedup across
  pages. Version 1.32.0 -> 1.33.0.
- Referrer-Policy + Permissions-Policy missing-header checks:
  `GeneralModule._check_headers()` now flags a missing
  `Referrer-Policy` (HDR-RP, INFO, CWE-200) and a missing
  `Permissions-Policy` (HDR-PP, INFO, CWE-693) on the root page,
  extending the HDR-* family alongside CSP, X-Content-Type-Options
  and HSTS. A site still sending the legacy `Feature-Policy` header
  is not flagged for Permissions-Policy, since it has set a feature
  policy under the old name. `tests/test_missing_security_headers.py`
  covers the flag/no-flag cases, per-header independence, the legacy
  header exception, case-insensitive matching, the missing-root-page
  case, and that the existing CSP/XCTO findings still fire alongside
  the two new ones. Version 1.31.0 -> 1.32.0.
- robots.txt sensitive-path audit: `GeneralModule._check_robots_txt()`
  fetches `/robots.txt` and flags Disallow entries naming admin, backup,
  config or similar paths as one LOW finding (ROBOTS-001, CWE-200) — the
  file is public, so those entries publish the site's hidden surface as
  a ready-made target list. Matching is segment-wise, so `/*.sql$`,
  `/.git/` and `/admin/` flag while a bare `Disallow: /`, `/configure`
  and near-universal entries such as `/login`, `/search` or `/tmp` do
  not. A missing file, a non-200 answer, or no sensitive entries flags
  nothing. Runs only in non-passive modes.
  `tests/test_robots_txt.py` covers the flag/no-flag cases,
  case-insensitivity, wildcard and dotfile paths, the five-path evidence
  cap, duplicate lines, failed probes, the passive-mode gate, plus a
  live end-to-end check against a local HTTP server. Version 1.30.0 -> 1.31.0.
- security.txt presence check: `GeneralModule._check_security_txt()`
  fetches `/.well-known/security.txt` and notes it as an INFO finding
  (SECTXT-001) when the file is published with a Contact: field, so the
  report records the site's documented disclosure channel. A missing
  file, a non-200 answer, or a file with no Contact: field flags nothing
  — without a contact there is no channel to note. Field names match
  case-insensitively per RFC 9116, and a bare mention of "contact" in
  prose is not a field. Runs only in non-passive modes.
  `tests/test_security_txt.py` covers the present/missing/no-contact
  cases, case-insensitivity, multiple contacts, prose false positives,
  failed probes and the passive-mode gate. Version 1.29.0 -> 1.30.0.
- TLS certificate expiry check: `GeneralModule._check_tls_cert_expiry()`
  reads the leaf certificate's notAfter over a raw TLS handshake and flags
  an already-expired certificate (TLS-001, MEDIUM, CWE-295) or one lapsing
  within 30 days (TLS-001, INFO) — validating clients refuse expired
  certificates, so expiry is a real outage risk. The context is
  unverified (dates are read, never trusted), so self-signed or expired
  certificates still yield their expiry; the dict form of getpeercert()
  is empty under CERT_NONE, so the DER form is read and the validity
  parsed with a stdlib-only TLV walker (`_not_after_from_der`). HTTP
  targets, healthy certificates and failed handshakes flag nothing.
  Runs only in non-passive modes. `tests/test_tls_cert_expiry.py` covers
  the expired/warning/healthy boundaries, the HTTP skip, the
  non-standard port, the passive-mode gate, the DER parser against a
  real openssl certificate, plus live end-to-end checks against a local
  TLS server. Version 1.28.0 -> 1.29.0.
- HTTP parameter pollution detection: `LogicVulnerabilityModule._check_parameter_pollution()`
  sends each query parameter twice and compares three responses (baseline,
  single-value control, duplicated) — a polluted answer that matches neither
  single-value answer is flagged (HPP-001, MEDIUM, CWE-235), so first-wins
  and last-wins servers are correctly not flagged. Divergence uses the same
  floor as the param-hint pre-pass (status change, or body-length delta above
  max(64B, 5%)), so a page that merely echoes the query string cannot
  false-positive on reflection alone. The polluted request is attached as
  behavioral proof (no marker, so the gate records it as not
  machine-verifiable rather than verified). `tests/test_parameter_pollution.py`
  covers first/last/concat/error/reflect behaviors, the per-parameter
  attribution, failed probes and the no-params case, plus a live check
  against a real local fixture server over the real `_request` path.
  Version 1.27.0 -> 1.28.0.
- Error-page header leak audit: `GeneralModule._check_error_page_headers()`
  probes a path that cannot exist and flags the error response when it
  discloses a Server/X-Powered-By/X-AspNet-Version banner the site's
  normal (2xx) pages suppress or disclose with a different value
  (ERRHDR-001, LOW, CWE-200) — error pages are often rendered by a
  different layer (reverse-proxy default page, framework handler) than
  the app's normal pages. A banner identical to the normal pages' is the
  INFO-SVR/INFO-XPB finding's job, not this one; a 2xx answer to the
  probe (catch-all page) or a failed probe flags nothing. Multiple leaks
  collapse to one finding per host. Runs only in non-passive modes.
  `tests/test_error_page_headers.py` covers both leak shapes, the
  same-banner exemption, X-Powered-By, 500 pages, catch-all 2xx, failed
  probes, cross-host baselines and the passive-mode gate, plus a live
  end-to-end check against leaking, clean and catch-all fixture servers.
  Version 1.26.0 -> 1.27.0.
- HTTP TRACE method detection: `GeneralModule._check_trace_method()` sends
  a real TRACE request to a unique probe path and flags the server when it
  answers 2xx and echoes the request line back (TRACE-001, MEDIUM,
  CWE-693) — the cross-site tracing exposure. The OPTIONS `Allow` header
  listing TRACE was already covered by MISCFG-001; this proves the method
  is actually live. The echo must contain the method name adjacent to the
  probe path, so a page that merely reflects the requested URL cannot
  false-positive, and the probe path token is the proof marker, so a
  `--retest` replay (TRACE to the same URL) reproduces it. Runs only in
  non-passive modes. `tests/test_trace_method.py` covers the echo,
  absolute-form echo, 405/501, no-echo, path-reflection, error-status and
  passive-mode cases, plus a live end-to-end check against echoing and
  405 fixture servers. Version 1.25.0 -> 1.26.0.
- Subresource Integrity verification: `GeneralModule._check_sri()` flags
  external HTTPS `<script src>` tags loaded without an `integrity`
  attribute (SRI-001, MEDIUM, CWE-829) — a compromised third-party host
  could otherwise inject arbitrary JavaScript into the page's origin.
  Same-host/subdomain scripts, scripts with a (non-empty) integrity
  attribute, HTTP scripts and inline scripts are not flagged; findings
  collapse to one row per (page host, script host) with a sample of the
  offending script URLs in the evidence. Passive check over already
  crawled HTML, so it runs in every mode. `tests/test_sri.py` covers the
  tag parser (quoting/order), the flag/skip rules, the collapse, and the
  passive-mode run. Version 1.23.0 -> 1.24.0.
- CSP nonce enforcement audit: `GeneralModule._check_csp_nonce()` flags
  pages whose Content-Security-Policy still lets inline scripts run
  without a nonce (CSP-001, MEDIUM, CWE-693) — either the effective
  script-src (falling back to default-src) allows 'unsafe-inline' with
  no nonce/hash token, or the policy sets no script-src/default-src at
  all. Only pages that actually contain a non-empty inline script are
  flagged; nonce- or hash-gated policies and policies that block inline
  scripts are not. Findings collapse to one row per host. Passive check
  over already crawled HTML, runs in every mode. `tests/test_csp_nonce.py`
  covers both flag reasons, the nonce/hash exemptions, the default-src
  fallback, the collapse, and the passive-mode run.
  Version 1.24.0 -> 1.25.0.

### Fixed
- Reports no longer reproduce the secrets they flag: `redact_url_secrets()`
  (new in scanner.py) masks values of sensitive-named query parameters as
  `[redacted]` and JWT-shaped tokens as `<jwt-redacted>` on every URL the
  report layer prints — pages_seen, finding URLs and proof URLs in JSON,
  text, CSV, HTML, SARIF and JUnit output, and dry-run entry-point URLs.
  Other parameters keep their original encoding, and a URL with nothing
  to redact passes through byte-identical. SENSDATA-008 evidence no longer
  prints the first 20 characters of a JWT found in page source. Only the
  serialized form redacts: the in-memory Finding keeps the real URL, so
  --retest can still replay the proof and checkpoints still persist it
  (`finding.to_dict()` stays raw). The sensitive-parameter stems and JWT
  shape regex moved from general.py into scanner.py as the single
  canonical copy. `tests/test_report_redaction.py` covers the helper,
  the to_dict redaction, all six renderers, the dry-run listing, the
  SENSDATA-008 evidence, and the raw-object guarantee. Version 1.44.0
  -> 1.45.0.
- Error-page responses are no longer silently skipped: `requests.Response.__bool__`
  is `.ok`, so the modules' `if not res` / `if res` guards discarded every 4xx/5xx
  page before any check read its body. All response-presence guards in the
  modules now test `res is None` instead (22 sites across 8 modules, including
  the positive `if res:` form in the XSS reflection and AUTH-004 enumeration
  checks, and the status-combined guards in the exposure and sensitive-data
  modules). A 500 page carrying a SQL error in its body now flags SQLI-001.
  `tests/test_error_page_responses.py` proves it against a live fixture
  server (500 + SQL error flags SQLI-001; 500 without a SQL error flags
  nothing) and fails on the old code. Version 1.21.0 -> 1.22.0.

### Added
- Authenticated scanning: `--auth-cookie NAME=VALUE` / `--auth-header
  "Name: Value"` (repeatable) apply credentials the operator already
  holds — a session cookie copied from a browser, a Bearer token — to
  the scan session (`xploit/auth.py`: `parse_auth_cookie` /
  `parse_auth_header` / `apply_static_auth`; cookies are scoped to the
  target host so they never leak to another host, malformed values fail
  fast before any request). The run's auth method (`cookie`, `header`,
  `cookie+header`, `login-form`, `none`) is recorded on `ScanResult`,
  carried in JSON reports and shown in the text report header; a
  successful `--login-url` records `login-form`, and `--login-url`
  conflicts with the static flags (one auth method per run).
  `tests/test_static_auth.py` covers parsing, fail-fast validation,
  live header propagation (including the cookie not being sent to
  another host), result/JSON/text reporting and the CLI conflict.
  Version 1.22.0 -> 1.23.0.
- WAF bypass payload rotation: `--waf-rotation` cycles the encoding of
  SQLi payloads per host (new `xploit/encodings.py`: `plain`, `url`,
  `double-url`, IIS-style `unicode` `%uXXXX`, plus a thread-safe
  per-host `PayloadRotator` so hosts rotate independently and two
  threads never draw the same encoding for one host in a row), wired
  through `WebScanner.rotate_payload()` into the SQLi probe path
  (GET query + form POST; JSON-body probes stay plain, since a JSON API
  has no URL-decoding layer to peel an encoding back). Off by default.
  `tests/test_waf_rotation.py` covers exact encodings, rotation order,
  per-host independence, the live wire encodings on GET/POST, the
  plain JSON body, and CLI wiring. Version 1.21.0 -> 1.22.0.
- WAF fingerprint note: `_build_target_profile` now detects common
  WAF/protection markers (Cloudflare, Akamai, ModSecurity, Sucuri,
  Imperva, F5 BIG-IP) from response headers (`cf-ray`, `x-akamai-*`,
  `x-sucuri-*`, `x-iinfo`, `Server` values), protection cookies
  (`__cfduid`, `cf_clearance`, `incap_ses_*`) and vendor-distinctive
  block-page text (`xploit/scanner.py`: `detect_waf`, module-level
  marker tables). Block-page markers are only checked on error
  responses (status >= 400), so a 200 page merely discussing a WAF
  cannot false-positive. Detected vendors land in `target_profile`
  as `waf`/`waf_signals` (JSON) and in the text report's coverage line
  (`WAF: Cloudflare`). `tests/test_waf_fingerprint.py` covers each
  vendor via headers/cookies/block pages, the 200-page guard, profile
  integration and dedupe, and a live fixture-server end-to-end.
  Version 1.19.0 -> 1.20.0.
- Multi-target checkpoint files: `--checkpoint`/`--resume` no longer
  require a single target (`xploit/checkpoint.py`: `target_slug` /
  `checkpoint_path_for_target`, `xploit/cli.py`: per-target derivation
  in `_run_multi_target`). A multi-target run writes one checkpoint
  per target (`scan.json` -> `scan.<target-slug>.json`, slug from
  host + non-default port + path); `--resume` reads the matching
  per-target file, scans a target fresh when its file is missing, and
  reports a finished checkpoint's findings without re-scanning it
  (`--retest` is skipped for restored results — it needs a live
  scanner). A corrupt per-target checkpoint is an `error` result for
  that target only, and the message goes to stderr so piped
  `--format json` stays parseable. Single-target runs keep using the
  given path unchanged, so old checkpoints still resume.
  `tests/test_multitarget_checkpoint.py` covers slug/path derivation,
  the per-target paths handed to the scanner, missing-resume fresh
  scans, finished-checkpoint restore without scanning, corrupt
  checkpoints, and live two-server end-to-end write + resume.
  Version 1.20.0 -> 1.21.0.
- JUnit XML output format: `--format junit` renders findings as native
  CI test results (`xploit/reporting.py`: `render_junit_report` /
  `render_junit_reports`, stdlib ElementTree) — one testsuite per scan
  result, one testcase per finding (`xploit.<finding-id>`), HIGH
  findings as `<failure>` elements with URL/parameter/evidence/CWE/
  impact/remediation, MEDIUM/LOW/INFO listed as passing testcases so
  the run stays visible without breaking the build; an unreachable
  target is a single `<error>` testcase instead of a silent zero-test
  pass. Multi-target runs produce one testsuite per target in a single
  `<testsuites>` document. `tests/test_junit_format.py` covers the
  document shape, the HIGH-only failure mapping, field presence,
  payload escaping, empty/unreachable targets, multi-target suites and
  the CLI end-to-end. Version 1.17.0 -> 1.18.0.
- `--respect-robots`: honor the target's robots.txt Disallow rules while
  crawling (`WebScanner(respect_robots=True)`; stdlib `RobotFileParser`
  against the `*` group, fetched once per scan). Disallowed entry points,
  links and OpenAPI-derived JSON targets are never requested — the crawl
  skips them instead of fetching and dropping them — and the distinct
  skipped count is reported as `robots_skipped` on `ScanResult`, in JSON
  output, and in the text report's coverage line. Off by default: a
  scanner's job is to probe what robots.txt hides, so honoring it is
  opt-in for policy-compliant scans. Fail-open: a missing or unfetchable
  robots.txt disallows nothing. Known limit, documented in the code:
  CPython's parser applies the first matching rule in file order, not
  the longest match, so an Allow listed after a broader Disallow does
  not override it. `tests/test_respect_robots.py` covers the parser
  surface, the disallow check, live fixture-server crawls (flag on/off,
  missing robots.txt), the dry-run result field and the CLI end-to-end.
  Version 1.16.0 -> 1.17.0.
- HTML report format: `--format html` renders a single self-contained
  HTML document (`xploit/reporting.py`: `render_html_report` /
  `render_html_reports`) — inline CSS, no external resources — for
  sharing with clients who will not read terminal output. Findings are
  grouped by severity with coloured badges and carry URL, parameter,
  method, evidence, verified status, impact and remediation; the header
  shows target, mode, duration, coverage and the severity summary with
  the verified count. Every finding is included (like JSON/CSV) and all
  finding text is HTML-escaped, so reflected payloads render as text,
  never markup. Multi-target runs produce one section per target in a
  single document. `tests/test_html_format.py` covers the document
  shape, summary counts, field presence, payload escaping, severity
  classes, empty/unreachable targets, multi-target sections and CLI
  parsing. Version 1.14.0 -> 1.15.0.
- Login-form auto-auth: `--login-url` + `--login-user`/`--login-pass`
  submit the login form once before the scan and reuse the session
  cookie for the whole run (new `xploit/auth.py`: stdlib-only form
  parsing, so no bs4 dependency — the first form carrying a password
  input is filled, hidden fields such as CSRF tokens ride along, and
  the username field is picked by name/id hints with a first-text-field
  fallback). The run fails fast when the login establishes no session
  (no new cookie and no redirect away from the login page), so a scan
  never silently runs anonymously against a logged-out surface; the
  flags are all-or-nothing and single-target only, like
  `--checkpoint`. `tests/test_login_auth.py` covers form parsing, live
  fixture-server login success/failure/no-form/unreachable cases and
  CLI validation. Version 1.15.0 -> 1.16.0.
- SARIF output format: `--format sarif` renders a SARIF 2.1.0 document
  (`xploit/reporting.py`: `render_sarif_report` / `render_sarif_reports`)
  that GitHub code scanning and other SARIF consumers can ingest — one
  run per scan result, one rule per distinct finding id (first-seen
  order, with CWE + category in properties), one result per finding
  (ruleId, level, evidence message, finding URL as the artifact
  location, plus parameter/method/confidence/verified/remediation in
  properties). Severity maps onto SARIF levels: HIGH -> error, MEDIUM
  -> warning, LOW/INFO -> note; unknown severities default to warning.
  Multi-target runs produce one run per target. `tests/test_sarif_format.py`
  covers the document shape, rule dedupe, level mapping, result fields,
  empty findings, multi-target runs and CLI parsing. Version 1.13.0 -> 1.14.0.
- JSON-body injection probing: operations with a declared
  `application/json` requestBody in a served OpenAPI/Swagger spec are
  now collected as JSON-body targets (`xploit/openapi.py`:
  `extract_json_targets` + `JsonTarget` — `$ref` and `allOf` schemas
  resolve, path templates fill with `1`, declared query params seed
  with `xploit`, POST/PUT/PATCH only; same scope/exclude filtering as
  seeded URLs). The SQLi module runs its full technique chain against
  each declared body field, sending payloads as a JSON object body with
  sibling fields at placeholder values, and the XSS module checks for
  verbatim reflection into JSON responses (new XSS-003 at MEDIUM —
  reflection into a JSON body only becomes XSS if a client-side sink
  renders the value as HTML; an HTML response reflecting into an
  executable context still reports as XSS-001). JSON findings carry a
  JSON proof body and `retest.py` replays those proofs with `json=`
  instead of urlencoded form data. `WebScanner.json_targets` is
  re-derived on every scan (resume re-fetches the spec), counted in
  `target_profile["json_targets"]`, and listed by `--dry-run` as kind
  `json`. `tests/test_json_body.py` covers extraction, `$ref`/`allOf`,
  discovery filtering, and live fixture-server SQLi/XSS/retest/dry-run
  cases. Version 1.12.0 -> 1.13.0.
- Nested sitemap recursion: `_discover_entry_points` now follows
  `<sitemap>` entries inside sitemap index files via new
  `WebScanner._collect_sitemap_urls` — `<sitemap>` entries recurse,
  `<url>` entries are pages (so a `.xml` page URL stays a page), and a
  document with no wrappers falls back to the old bare-`<loc>` shape
  (`.xml` entries treated as nested sitemaps). Recursion stops at 3
  levels / 50 fetched documents, repeats are skipped, nested sitemaps
  must be same-origin, and `.xml.gz` sitemaps are skipped (gzipped
  bodies are not decompressed). Nested sitemap URLs are never entry
  points themselves. `tests/test_sitemap_recursion.py` covers index
  recursion, self-referencing indexes, the depth cap, off-origin
  entries, the `.xml`-page case, the unwrapped fallback, `.xml.gz`
  skipping and a live fixture server.
- YAML OpenAPI spec seeding: `_discover_entry_points` now also fetches
  `/openapi.yaml` and `/swagger.yaml` alongside the JSON spec paths, so
  YAML-only API docs seed the crawl too. New stdlib-only
  `xploit/yamlmini.py` (`parse_yaml_subset`) parses the subset real
  specs use — block mappings/sequences, quoted/plain/flow scalars with
  YAML typing, block scalars, comments, `---` markers — and returns
  `None` for anything outside it (anchors, aliases, tags, explicit
  keys, tabs, multi-document files) so an unparseable spec never breaks
  the crawl. `xploit/openapi.py` now also accepts numeric server-variable
  defaults/enums (YAML types its scalars; `default: 2` stringifies to
  `"2"`). `tests/test_openapi_yaml.py` covers the parser, discovery and
  a live fixture server.
- `--dry-run` entry-point listing: `WebScanner(dry_run=True)` crawls and
  returns a `ScanResult` with status `"dry-run"`, no findings, and an
  `entry_points` list (crawled pages with query parameters, discovered
  forms with action/method/field names, exact duplicates collapsed) that
  is serialized into JSON reports; the text report prints the listing
  instead of "No findings detected." No scan module runs, so no probe
  traffic is sent; no checkpoint is written, and `--checkpoint` /
  `--resume` / `--retest` combos fail fast (exit 2). The crawl itself
  is plain GET discovery, which is what is being listed.
  `tests/test_dry_run.py` covers the listing, dedupe, no-checkpoint
  write, text rendering and CLI guards.
- Blind LDAP detection (LDAP-002): boolean-based differential check for
  backends that swallow error text — a plain impossible value must sit
  within 150B of the baseline, and two structurally different wildcard
  probes (`*`, `*)(uid=*`) must both come back more than 200B longer
  (more directory entries returned). Any LDAP error marker in a blind
  probe aborts the verdict so LDAP-001's error path stays authoritative,
  and a single expanding wildcard never flags. Medium confidence: the
  confirmation is behavioral (a length gap), so the finding carries no
  substring marker and the provenance gate honestly leaves it
  unverified until an analyst confirms it; the proof URL replays the
  wildcard request for manual verification.
  `tests/test_blind_ldap.py` covers both-wildcards, one-wildcard,
  identical-response, unstable-page, error-marker-abort and
  error-path-wins cases.
- OpenAPI spec seeding: `_discover_entry_points` now also fetches
  `/openapi.json` and `/swagger.json` (quiet, best-effort) and feeds
  their declared paths into the crawl via new `xploit/openapi.py`
  (`extract_openapi_paths`). OpenAPI 3 server URLs (relative, absolute
  or templated with defaults/enums) and Swagger 2 host/scheme/basePath
  are resolved; path templates fill with `1`, declared query params
  seed with `xploit`, and same-origin/scope/exclude filtering still
  applies. Malformed specs yield no seeds and never break the crawl.
  `tests/test_openapi.py` covers both spec versions, templating,
  server variables, off-origin filtering and a live fixture server.
- Scan resume (`--checkpoint FILE` / `--resume FILE`, single-target):
  new `xploit/checkpoint.py` writes versioned JSON checkpoints via a
  temp file + rename (mirroring the DurbX pattern), recording the
  target, crawled pages, discovered forms, completed module names and
  their findings. A resumed scan seeds its crawl from the checkpoint's
  pages, skips completed modules entirely, restores their findings into
  the final report, and writes progress back to the same file; a
  target mismatch or an already-finished checkpoint fails fast, and a
  checkpoint write failure is recorded in `errors` without failing the
  scan. Page responses are not persisted, so crawled pages are
  re-fetched to rebuild the in-memory page table.
  `tests/test_checkpoint.py` covers the round-trip, validation errors,
  module skipping, finding restoration, crawl seeding and the
  write-failure path.
- `--format csv`: one row per finding (`id`, `severity`, `url`, `parameter`,
  `evidence`) for spreadsheet pipelines. All findings are included (like JSON),
  multi-target runs share a single header row, and the csv module's quoting
  round-trips evidence containing commas, quotes or newlines.
  `tests/test_csv_format.py` covers the header/rows, quoting round-trip,
  empty-result and multi-target cases.
- Retest summary in JSON reports: `_retest_if_requested` used to only print
  the tally, so pipelines lost it. The tally is now stored on
  `ScanResult.retest_summary` (`{confirmed, fixed, unverifiable, skipped}`,
  `null` when no retest ran) and serialized by `to_dict()`.
  `tests/test_retest_summary.py` covers the default, the stored tally
  (confirmed + passive-skipped) and the flag-off no-op.
- **Stage 3 — judge findings in context** (context-aware deduplication and scoping):
  - CORS findings are now collapsed to one `CORS-001` per `(host, severity)` class
    instead of one per probed URL; the collapsed evidence notes the endpoint count
    and up to five sample paths, eliminating duplicate-flood reports on sites with
    a uniform CORS policy.
  - `ScanResult.to_dict()` now includes `unique_issue_count`: the number of distinct
    finding IDs in the result, giving JSON consumers a quick measure of issue breadth.
  - The Stage 2 inert-param skip (zero-signal params bypass injection probing) and the
    external-form-action scope guard are now applied to `advanced_injection`
    (LDAP, XML/XXE, NoSQL, SSTI) and `injection_advanced` (command injection,
    traversal) in addition to SQLi and XSS — no hint or any signal always falls
    back to full probing.  `tests/test_stage3_context.py` covers all new behavior.

- **Stage 2 — learn during scan** (param-hint pre-pass, hint-driven skipping):
  - `_build_param_hints()` probes each URL param / form field once with a
    unique marker after the crawl (active/full modes, capped at 80 params)
    and records whether it reflects input or changes the response.
    Counts land in `target_profile` as `params_probed` / `params_inert`.
  - SQLi: params with zero response signal run a reduced chain (error-based
    plus one time-based payload; union/boolean/stacked skipped), and the
    error/boolean/stacked techniques now share one cached baseline request
    per param instead of fetching three.
  - XSS: reflected payloads are skipped for params whose marker never
    reflected; stored-XSS probing is unchanged.
  - SQLi and XSS both skip forms whose action points at a different host —
    probing third-party endpoints is out of scope.
  - No hint (or any signal) always falls back to the full pre-Stage-2
    probing. `tests/test_stage2_learning.py` covers the new behavior.

- **Stage 1 — smart scanner** (binary-asset filtering, target profiling, DBMS-aware SQLi):
  - Binary assets (images, fonts, media, archives) are now skipped during the
    crawl — their links are never enqueued and their responses are never stored
    in `pages`, cutting wasted max_pages slots and memory on asset-heavy sites.
    A new `assets_skipped` counter tracks how many were dropped.
  - `_build_target_profile()` fingerprints the target stack (IIS/ASP.NET,
    PHP, PostgreSQL) from crawled headers and URL extensions. The resulting
    `target_profile` dict (with `dbms_hint`, `dbms_signals`, and `stack_hints`)
    is stored on the scanner and included in `ScanResult.to_dict()`.
  - SQLi time-based probes are now DBMS-aware: when `dbms_hint` is `'mssql'`
    only the `WAITFOR DELAY` payload fires; `'mysql'` fires only `SLEEP()`
    payloads; `'postgres'` fires only `pg_sleep()`. `'unknown'` fires all
    families (unchanged). The MSSQL-only `EXEC sp_MSforeachtable` stacked-
    query payload is similarly skipped when the hint points to another DBMS.
  - CORS probing now skips binary-asset URLs before the per-endpoint
    shape-dedupe pass, further reducing redundant requests.
  - `tests/test_stage1_smart.py` (40+ tests) covers all four changes.

- `--max-depth DEPTH`: alias for `--depth` (crawl depth); when both flags
  are given, `--max-depth` wins, so there is exactly one effective depth
  per run. `tests/test_max_depth.py` covers the alias, the precedence,
  and hand-built namespaces that predate the flag.
- LDAP-001 retest coverage: `tests/test_ldap_retest.py` proves the
  generic `--retest` pass replays LDAP findings (GET confirmed/fixed,
  blocked replay unverifiable, POST form-data round-trip, passive skip) —
  the module already attached replayable proof, but no test covered it.
- CSRF token detection now covers PUT, PATCH, and DELETE forms, not just
  POST: any state-changing form method without a CSRF token field is
  flagged as CSRF-001 (GET forms and lone search fields are still
  skipped). `tests/test_csrf_methods.py` covers the new methods, the
  GET skip, and the token-present case.
- Version-fingerprint header findings (`Server:`, `X-Powered-By:`,
  `X-AspNet-Version:`) are now collapsed to one report row per (host,
  header, value) across all crawled pages instead of one row per URL —
  and banners served only on sub-pages are now found too (previously
  only the root page was checked). The evidence counts the pages that
  repeated the banner. `tests/test_header_collapse.py` covers the
  collapse, the sub-page-only case, and distinct values staying
  separate.
- Finding dedupe key: the same (id, URL, parameter) finding is now reported
  once across GET and POST instead of twice. The dedupe key
  (`finding_dedupe_key()` in scanner.py) normalizes the URL — query string,
  fragment, host case, default ports, and trailing-slash noise are folded
  away — so a GET hit on the crawled page URL and a POST hit on the bare
  form action collapse into one report row (first reporter wins; the HTTP
  method is deliberately excluded from the key). Both the module-local and
  the scanner-wide dedupe sets now use this single canonical key (previously
  two inconsistent ad-hoc tuples), and auth_advanced's COOK-flag suppression
  lookup normalizes its comparison URL the same way.
  `tests/test_finding_dedupe.py` (18 tests) covers GET/POST collapse,
  normalization variants, non-collapse cases, malformed-URL safety, and the
  suppression lookup.
- Per-host connection pool tuning: the urllib3 `HTTPAdapter` is now created
  with `pool_connections`/`pool_maxsize` scaled from the thread count
  (`max(10, threads)`) instead of the fixed 10/10 defaults, so high-thread
  scans reuse keep-alive connections instead of churning TCP+TLS handshakes
  against a too-small pool. Low thread counts keep the urllib3 defaults
  (never shrunk). The `--threads` help text documents the effect.
  `tests/test_pool_sizing.py` (4 tests) covers default preservation,
  high-thread scaling, the no-shrink floor, and http/https adapter parity.
- `--proxy URL`: route all scan traffic through an HTTP/HTTPS proxy
  (Burp-style local intercept) via the requests session — previously no
  proxy support existed at all. A bare `host:port` is treated as
  `http://host:port`, credentials in the URL are preserved, and bad values
  (non-http(s) scheme, no host, bad port, blank) fail fast at scanner
  construction via `scanner.parse_proxy_url`. The session mapping applies
  to every request including manual redirect hops in `_request`.
  `tests/test_proxy_flag.py` (19 tests) covers parser wiring, normalization,
  credential preservation, fail-fast validation, and session application.
- `--user-agent STRING`: the CLI now exposes the `WebScanner(user_agent=...)`
  knob that already existed but was never wired through — a custom UA is
  sent on every request, defaulting to the previous Chrome 125 string
  (`scanner.DEFAULT_USER_AGENT`). A `--header "User-Agent: ..."` override
  applied after construction still wins, and a blank UA fails fast at
  scanner construction. `tests/test_user_agent_flag.py` (9 tests) covers
  parser defaults/wiring, the scanner default, None-means-default for
  hand-built Namespaces, blank rejection, and header-override precedence.
- Open-redirect payload coverage: `next`/`url`/`redirect`/`return`/`dest`
  parameters are now probed with a 6-form bypass family (standard,
  protocol-relative `//host`, backslash `\\/\\/host`, percent-encoded
  scheme, double-encoded scheme, null-byte prefix) instead of one literal
  URL, catching validators that strip or compare only one representation
  of the destination. Detection normalizes backslashes before parsing the
  `Location` netloc; one finding per vulnerable parameter, with the
  successful form named in the evidence. `tests/test_open_redirect_payloads.py`
  (21 tests) covers every form, sibling-domain/relative-URL non-fires,
  payload integrity through query mutation, and the one-finding rule.
- `--modules LIST`: run only the named scan modules (e.g.
  `--modules xss,sqli`) for faster targeted scans; repeatable and
  case-insensitive, with friendly aliases (`traversal`/`command` → `cmd`,
  `sensitive`/`sensitive-data` → `data`, `injection`/`multivector`/`multi-vector`
  → `advanced`). Unknown names fail fast at scanner construction with the
  valid key list; the fan-out keeps canonical registry order regardless of
  typing order. An explicit selection overrides the `--mode`-based module
  gating, and is recorded as `modules` in the JSON report plus a "Modules
  selected" line in the text summary. Mirrors as `WebScanner(modules=...)`.
  `tests/test_modules_flag.py` (34 tests) covers parsing, aliases, eager
  validation, CLI wiring, and end-to-end module filtering.
- `--parallel-modules N` (default 4, parallel by default): run up to N scan
  modules concurrently side by side on the same terminal instead of one
  after another (`1` restores the old sequential loop). Module
  findings still flow through the locked dedupe in
  `BaseModule.add_finding`, one crashing module cannot kill its siblings,
  and each module reports an exact per-module finding count via the new
  `findings_added` counter (a global len() diff would race). Parallel runs keep
  the same `on_progress` contract as sequential (bounded per-module events +
  final "Checks complete") and the CLI's per-module done lines now carry the
  running request count (`· N req`), since one animated bar cannot represent
  N concurrent modules — same rationale as multi-target mode.
  `tests/test_parallel_modules.py` (11 tests) covers the CLI wiring,
  sequential-order preservation, true overlap, crash isolation, hook
  behavior, and worker-count capping.

### Fixed
- LDAP error-pattern regression: the `--parallel-modules`-era rewrite of the
  pattern table (LDAP_ERROR_PATTERNS) had dropped 7 vendor signatures from
  the 2026-10-14 coverage pass (`LdapErr: DSID`, `80090308`, `Net::LDAP`,
  `LDAPFilterSyntaxError`, `Invalid search filter`, `Invalid attribute
  syntax`, `Server is unwilling to perform`) — those backends were no
  longer detected at all. Restored; `DirectoryServicesCOMException` is now
  ordered before `System.DirectoryServices` so the evidence names the
  precise exception type. `tests/test_ldap_patterns.py` +
  `tests/test_ldap_confirmation.py` back to 43/43 green.

### Docs
- README: added 4 real terminal captures (`assets/screenshots/`, 2026-10-06) —
  banner, live findings with `✓ verified` / `○ unverified` evidence gating,
  scan report, and `--retest` mode — taken from a real scan of the bundled
  deliberately-vulnerable test app.
- README: documented the `--output` and `--retest` CLI flags (previously
  missing from the CLI options section).
- README: removed the GitHub Actions workflow bullet — the repo has no
  `.github/` workflow; kept the JSON-output and quiet-mode CI notes, and
  documented the exit-code contract (1 when any HIGH finding is reported,
  0 otherwise).
- README/HOW_TO_TEST expected-results correction: the bundled test app yields
  11 findings (5 HIGH, 4 MEDIUM, 1 LOW, 1 INFO), verified by running
  Xploit v1.6.0 against it. (An earlier draft of this entry recorded
  10/4 here: a missing `"unrecognized token"` sqlite marker had blinded the
  SQLi module on the test app's `/sqli` endpoint — fixed under Unreleased,
  see "Fixed" below.)

### Fixed
- HTTP read-path hang: full/active scans could stall 15+ minutes on a single
  ESTABLISHED connection (process sleeping in `poll()`), ignoring `--timeout`.
  Root cause: `requests`' timeout is per socket operation, and response bodies
  were read with plain `res.text`/`res.content` — a server dribbling one byte
  every (timeout - 1) seconds holds the connection open forever. `_request`
  now streams every body through `_consume_body`, which reads in a daemon
  thread with a hard total deadline (`read_deadline`, default
  `max(5 * timeout, 30)`s, overridable via `WebScanner(read_deadline=...)`).
  On expiry the socket is shut down for reading (a cross-thread `close()`
  would block on the BufferedReader lock held by the in-flight read) and
  whatever arrived is kept, so modules see partial content instead of the
  scan hanging. Also new: a 10 MB per-response body cap, lenient
  Content-Length enforcement (short bodies are kept and the shortfall is
  logged instead of raising `IncompleteRead`), and explicit release of
  redirect-hop connections. `tests/test_read_deadline.py` covers the drip,
  abort, truncation, and derivation cases against a local HTTP server.
- Restored error-based SQLi detection on sqlite backends: added
  `"unrecognized token"` to `SQL_ERRORS` in `xploit/scanner.py`. The bundled
  test app's `/sqli` endpoint leaks exactly this sqlite diagnostic, but no
  marker matched it, so the SQLi module was blind there (0 findings). The
  marker is FP-safe: the fresh-baseline gate suppresses it whenever a benign
  response already contains it. Bundled-app expected results are back to
  11 findings (5 HIGH, 4 MEDIUM, 1 LOW, 1 INFO).
- Added regression tests (`SqliteErrorMarkerTest` in
  `tests/test_sharpened_proofs.py`, 2 tests): the sqlite diagnostic fires
  exactly one SQLI-001 finding with the real module end-to-end, and stays
  silent when the marker is already present in the benign baseline.

### Added
- LDAP error-pattern coverage: the `LDAP-001` error signature list grew from
  6 generic strings to 23 vendor-documented patterns (`LDAP_ERROR_PATTERNS` in
  `xploit/modules/advanced_injection.py`) — Java JNDI / Sun (`javax.naming.*`,
  `com.sun.jndi.ldap`), Novell eDirectory (`com.novell.ldap`), UnboundID
  (`com.unboundid.ldap`), Apache Directory (`org.apache.directory`),
  Spring LDAP (`org.springframework.ldap`), PHP `ldap_*` extension warnings,
  python-ldap errors, .NET `System.DirectoryServices`, OpenLDAP CLI error
  text, and Active Directory `LdapErr:`/`DSID-` diagnostics. Matching stays
  case-insensitive and baseline-differenced (a marker only counts when absent
  from the baseline response); `tests/test_ldap_coverage.py` pins the list,
  the matching rules, and an end-to-end flag on a new vendor signature.
- LDAP two-round-trip confirmation: `LDAP-001` now flags only when TWO
  structurally distinct malformed filters (`LDAP_CONFIRM_PAYLOADS`) both
  produce LDAP error output — a page where any changed input trips a generic
  error template no longer becomes a finding. `tests/test_ldap_confirmation.py`
  covers the confirm-required path, the clean-confirm negative, None-tolerant
  confirmation, and that confirmation requests are never sent when nothing
  matched in the discovery round.
- `--jitter N` CLI flag (and matching `WebScanner(jitter=...)` keyword):
  adds up to N extra random seconds to each request's spacing, on top of
  `--rate-limit`. A fixed rate limit produces metronomic traffic that naive
  rate-based WAF rules fingerprint easily; jitter smooths the timing out.
  Negative values are rejected; `tests/test_rate_jitter.py` covers
  validation, the delay math (deterministic via monkeypatched uniform/sleep),
  and the CLI surface.
- `--exclude PATTERN` CLI flag (repeatable): skips crawling any URL matching
  the pattern. Patterns are Python regexes matched against the full URL and are
  compiled eagerly, so an invalid pattern fails fast with a clear error.
  Exclusions apply to entry-point discovery (robots.txt/sitemap candidates)
  and to every followed link; excluded URLs are never requested. `WebScanner`
  takes a matching `exclude=[...]` keyword, `ScanResult` carries
  `exclude_patterns` (text report prints them, JSON report includes them), and
  `tests/test_exclude_flag.py` covers parsing, regex semantics, and an
  end-to-end crawl against a local HTTP server.
- XSS module: 8 new event-handler attribute context payloads — single-quote
  attribute breakout (`xploit' onfocus='alert(1)`), a no-interaction
  breakout pair (`xploit" autofocus onfocus="alert(1)`), autofocus carriers
  (`<input>` / `<select>` with `autofocus onfocus`), a modern pointer-handler
  breakout (`onpointerover`), an SMIL `onbegin` probe, an `<audio onerror>`
  carrier, and a tab-separated `<img onerror>` variant for space-based
  filters. The reflection check's active-vector markers were extended with
  `onfocus`, `autofocus`, `onpointerover`, and `onbegin` so the new probes
  confirm when reflected into executable contexts.
- JSON report now includes top-level `total_findings` and `verified_findings`
  counts alongside the per-severity `summary`, so dashboards and CI pipelines
  can consume scan totals without post-processing the findings array.
- Added 25 progress-heartbeat tests (`tests/test_progress_heartbeat.py`):
  on_request hook contract, end-to-end run_scan wiring of the live N-req
  counter, the redirect-hop bound (11 requests for a long chain, not 30),
  and the 5 MB oversize-page cap.
- Added 100 more regression tests (188 total passing at the time; the suite
  now stands at 229 passing).

### Bug-fix pass (deep audit)
- Fixed GET-form injection payloads being silently dropped: `mutate_query()`
  now appends the parameter (plus sibling form fields) when the action URL
  carries no query string, so SQLi/command/SSTI payloads actually reach the
  target.
- Fixed brute-force false positives: a redirect counts as login success only
  when its target differs from the baseline redirect and doesn't point at
  login/auth; removed bare "error" from failure indicators and the 2x-baseline
  response-size heuristic.
- Fixed brute-force credential stuffing of registration forms: signup/register
  actions and confirm-password forms are excluded; bare "name" no longer
  counts as a username (token-based matching).
- Fixed path-traversal false positives: markers must be new relative to a
  fresh benign baseline; generic `bin/bash` removed as standalone proof.
- Fixed SQLi false positives: removed generic "database error" /
  "internal server error" markers; error-based and stacked-query checks use
  fresh baseline probes instead of stale crawl responses.
- Fixed `max_pages` race in the parallel crawler: concurrent future
  completions could overshoot `max_pages`. The cap is now enforced per
  completed future, and leftover in-flight requests are cancelled when the
  cap is hit so the target gets no pointless traffic (plus a 5x hammer
  regression test).
- Fixed `--no-color` leaking ANSI escape codes into the saved report:
  report-file output is now clean under `--no-color` and colored otherwise.
- Fixed vacuous XSS confirmation: reflections are now judged by the markup
  *before* the payload (comments, textarea/title/style/script and inert
  attributes rejected); the payload itself must carry an active vector.
  Evidence states script execution was not dynamically confirmed in a browser.
- Fixed `--retest` misclassifying blocked/error responses as "fixed": HTTP
  4xx/5xx, WAF/block pages, rate limits, failed replays and login redirects
  are now `unverifiable`.
- Fixed crawler dropping HTTP error pages (4xx/5xx forms/links were lost).
- Fixed active payloads being delivered off-origin via cross-origin redirects
  (re-issued unfollowed; same-origin chains unchanged).
- Fixed unbounded crawl wait (now bounded, with stall reporting) and retries
  (bounded, idempotent-only, POSTs never retried).
- Fixed one crashing module aborting the whole scan (isolated per module).
- Fixed `--scope-prefix` seeding (prefixed entry point added) and path
  boundaries (`/api` no longer matches `/apiv2`).
- Fixed cookie flag checks reading attributes instead of substring-matching
  the raw header (a `secure_mode` cookie value no longer fakes the Secure
  flag); all Set-Cookie headers inspected; session/CSRF field names
  token-matched (`consideration`/`author`/`residue` no longer match).
- Fixed open-redirect check to catch protocol-relative destinations
  (`//example.com/...`).
- Fixed sensitive-file/debug probes skipping 301-served files (single
  in-scope redirect followed, off-origin never).
- Fixed CORS severity logic (credential-aware) and duplicate probing.
- Fixed duplicate cookie findings across modules (COOK-00x vs AUTH-006).
- Fixed duplicate query parameters being collapsed in SQLi URL checks and
  empty-body boolean-blind baselines being skipped.
- Fixed XXE/SSTI/NoSQL checks: baseline-relative markers, distinctive SSTI
  arithmetic (1337/1903), case-insensitive NoSQL matching, full payloads in
  evidence, replayable proof attached for LDAP/XXE/XML/NoSQL/SSTI.
- Fixed terminal escape injection via server-controlled finding fields
  (sanitized before display); report file output keeps JSON evidence intact.
- Fixed report box alignment, dangling verification dash, stale retest
  progress redraws; "report written" notice now goes to stderr so piped JSON
  stays parseable.
- Added 5 MB HTML-parsing cap, thread-count clamp, case-insensitive origin
  comparison with default-port handling, fragment stripping before crawl
  dedup, lock-guarded request counters/rate limiting, userinfo stripping in
  URLs, and clean `ValueError` for missing target URLs.
- Fixed redirect handling: manual same-origin-only following (max 10 hops,
  loop detection) replaces requests' 30-hop auto-follow. `javascript:`/non-HTTP
  `Location` targets are never followed, redirect loops are reported instead of
  stalling, and 307/308 POST bodies can never be forwarded off-origin.
- Fixed XSS context analysis: a `javascript:` URI payload reflected into a
  URL-bearing attribute (href/src/action/...) is now correctly treated as an
  executable context; other attributes holding the same text stay inert.
- Fixed `normalize_url`: non-HTTP(S) schemes like `ftp://` now raise
  ValueError instead of being mangled into `http://ftp://...`.
- Removed dead code: `IDOR_URL_PATTERNS`, `_render_finding_lines`.
- Regression suite grew from 13 to 44 tests covering every fix above.

### Evidence-gated findings + retest
- Added `--retest`: re-fires each verified finding's proof request after the
  scan and records `confirmed` / `fixed` / `unverifiable`. Refused in passive
  mode (retest is active traffic by definition).
- Added `--output PATH`: writes the report (text or JSON) to a file with ANSI
  colors stripped.
- SQLi and XSS modules now attach replayable proof to their findings.
- Fixed IDOR probes running in passive mode (now gated with the other active checks).
- Fixed crawler dedup keeping query parameter names (`/?sessionid=abc` crawls as
  its own page; `/item?id=1` vs `/item?id=2` still dedupe by shape).
- Fixed duplicate `AdvancedInjectionModule` class names
  (`MultiVectorInjectionModule`, `CommandTraversalModule`).
- Fixed email regex character class (`[A-Z|a-z]` → `[A-Za-z]`).
- 404 responses during probing no longer logged as scan errors.
- CORS check now evaluates every crawled page instead of stopping at the first hit.
- Corrected README claims: 4 SQLi techniques (not 5, no time-based), output-based
  command-injection detection, version badge 1.6.0, 11 expected findings on the
  vulnerable test app (5 HIGH, 4 MEDIUM, 1 LOW, 1 INFO).

## 1.6.0

- Consolidated the final scanner under the Xploit name.
- Added custom `--header` and `--cookie` options for authenticated scans.
- Added exposure checks for sensitive config files, exposed diagnostic endpoints, directory listing, technology headers, sensitive HTML comments, and predictable object identifiers.
- Kept passive mode limited to observed responses/forms and reserved active probes for active/full scans.
- Improved progress reporting, JSON output, CLI option coverage, and regression tests.

## 1.5.0

- Added modular scanner structure and richer report metadata.
- Added scan modes, path scoping, rate limiting, JSON output, and quiet/no-color controls.

## 1.0.0

- Initial CLI scanner release.
- Added bounded same-origin crawling.
- Added checks for SQL Injection, XSS, CSRF, Command Injection, Directory Traversal, Insecure HTTP Headers, Broken Authentication, Sensitive Data Exposure, Open Redirect, and Security Misconfiguration.
- Added detailed terminal output with evidence, impact, remediation, CWE, and validation guidance.
- Added universal `xploit` command support.
