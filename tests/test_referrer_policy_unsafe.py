"""Referrer-Policy unsafe value audit: a page whose effective
Referrer-Policy is unsafe-url (RP-002, LOW) sends the full URL,
query string included, as the Referer header to any origin. The
header takes a comma-separated fallback list and the browser uses
the last token it recognizes, so "unsafe-url, no-referrer" is safe
while "no-referrer, unsafe-url" is not. Any other effective policy,
or a missing header, flags nothing."""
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
    # Satisfy the other missing-header checks so only RP-002 varies.
    return {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
    }


def test_unsafe_url_flags_rp_002():
    headers = _full_headers()
    headers["Referrer-Policy"] = "unsafe-url"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    findings = _by_id(scanner, "RP-002")
    assert len(findings) == 1
    assert findings[0].severity == "LOW"
    assert findings[0].name == "Unsafe Referrer-Policy"
    assert findings[0].category == "Insecure HTTP Headers"
    assert findings[0].cwe == "CWE-200"
    assert "unsafe-url" in findings[0].evidence
    assert "full URL" in findings[0].evidence
    assert "Referer" in findings[0].impact
    assert findings[0].url == "http://x/"


def test_unsafe_url_case_insensitive_flags():
    headers = _full_headers()
    headers["Referrer-Policy"] = "Unsafe-URL"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert len(_by_id(scanner, "RP-002")) == 1


def test_fallback_list_ending_unsafe_url_flags():
    # The last recognized token wins: unsafe-url is effective here.
    headers = _full_headers()
    headers["Referrer-Policy"] = "no-referrer, unsafe-url"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert len(_by_id(scanner, "RP-002")) == 1


def test_fallback_list_ending_safe_policy_flags_nothing():
    # unsafe-url first, no-referrer last: no-referrer is effective.
    headers = _full_headers()
    headers["Referrer-Policy"] = "unsafe-url, no-referrer"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert _by_id(scanner, "RP-002") == []


def test_safe_policy_flags_nothing():
    headers = _full_headers()
    headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert _by_id(scanner, "RP-002") == []


def test_unknown_value_flags_nothing():
    # No recognized token: the effective policy cannot be determined.
    headers = _full_headers()
    headers["Referrer-Policy"] = "not-a-policy"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert _by_id(scanner, "RP-002") == []


def test_missing_header_flags_nothing():
    # A missing Referrer-Policy is HDR-RP's case, not RP-002's.
    headers = _full_headers()
    del headers["Referrer-Policy"]
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert _by_id(scanner, "RP-002") == []
    assert len(_by_id(scanner, "HDR-RP")) == 1


def test_unsafe_url_on_https_root_flags_too():
    # RP-002 is not scheme-gated: the leak happens on HTTP and
    # HTTPS alike.
    headers = _full_headers()
    headers["Referrer-Policy"] = "unsafe-url"
    headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    module, scanner = _module({
        "https://x/": Resp("https://x/", headers),
    })
    scanner.root = "https://x/"
    module._check_headers()
    assert len(_by_id(scanner, "RP-002")) == 1
