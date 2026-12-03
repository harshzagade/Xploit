"""Permissions-Policy wildcard audit: a page whose Permissions-Policy
grants camera, microphone or geolocation to any origin ("*", PP-002,
LOW) hands those powerful features to every embedded document. The
allowlist is a parenthesized token list (camera=(self ...)) or the
bare legacy form (camera=*); a "*" token in either form is a wildcard
grant. Empty allowlists and origin-restricted ones flag nothing, and
a missing header is HDR-PP's case, not PP-002's."""
from xploit.modules.general import GeneralModule
from xploit.scanner import WebScanner


class Resp:
    def __init__(self, url, headers):
        self.url = url
        self.headers = headers


def _module(pages):
    scanner = WebScanner("http://x/", mode="passive", depth=0, max_pages=16)
    scanner.root = "http://x/"
    scanner.pages = pages
    return GeneralModule(scanner), scanner


def _by_id(scanner, fid):
    return [f for f in scanner.findings if f.id == fid]


def _full_headers():
    # Satisfy the other missing-header checks so only PP-002 varies.
    return {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(self), microphone=(), geolocation=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
    }


def test_bare_wildcard_flags_pp_002():
    headers = _full_headers()
    headers["Permissions-Policy"] = "camera=*"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    findings = _by_id(scanner, "PP-002")
    assert len(findings) == 1
    assert findings[0].severity == "LOW"
    assert findings[0].name == (
        "Permissions-Policy Grants Sensitive Features to Any Origin")
    assert findings[0].category == "Insecure HTTP Headers"
    assert findings[0].cwe == "CWE-693"
    assert "camera" in findings[0].evidence
    assert "any origin" in findings[0].evidence
    assert findings[0].url == "http://x/"


def test_parenthesized_wildcard_flags():
    # camera=(self *) still grants the feature to any origin.
    headers = _full_headers()
    headers["Permissions-Policy"] = "camera=(self *)"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert len(_by_id(scanner, "PP-002")) == 1


def test_multiple_wildcards_collapse_to_one_finding():
    headers = _full_headers()
    headers["Permissions-Policy"] = (
        "camera=*, microphone=*, geolocation=*")
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    findings = _by_id(scanner, "PP-002")
    assert len(findings) == 1
    for feature in ("camera", "microphone", "geolocation"):
        assert feature in findings[0].evidence


def test_origin_restricted_allowlist_flags_nothing():
    headers = _full_headers()
    headers["Permissions-Policy"] = (
        'camera=(self "https://example.com"), microphone=(), '
        "geolocation=(self)")
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert _by_id(scanner, "PP-002") == []


def test_empty_allowlist_flags_nothing():
    headers = _full_headers()
    headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()")
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert _by_id(scanner, "PP-002") == []


def test_wildcard_on_other_feature_flags_nothing():
    # Only camera/microphone/geolocation are sensitive enough for
    # this finding; payment=* is not PP-002's case.
    headers = _full_headers()
    headers["Permissions-Policy"] = "payment=*"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert _by_id(scanner, "PP-002") == []


def test_feature_name_case_insensitive_flags():
    headers = _full_headers()
    headers["Permissions-Policy"] = "Camera=*"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert len(_by_id(scanner, "PP-002")) == 1


def test_missing_header_flags_nothing():
    # A missing Permissions-Policy is HDR-PP's case, not PP-002's.
    headers = _full_headers()
    del headers["Permissions-Policy"]
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert _by_id(scanner, "PP-002") == []
    assert len(_by_id(scanner, "HDR-PP")) == 1


def test_wildcard_on_https_root_flags_too():
    # PP-002 is not scheme-gated: the grant applies on HTTP and
    # HTTPS alike.
    headers = _full_headers()
    headers["Permissions-Policy"] = "geolocation=*"
    headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    module, scanner = _module({
        "https://x/": Resp("https://x/", headers),
    })
    scanner.root = "https://x/"
    module._check_headers()
    assert len(_by_id(scanner, "PP-002")) == 1
