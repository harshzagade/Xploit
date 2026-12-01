"""X-XSS-Protection disabled audit: a page that sends
X-XSS-Protection: 0 (XSS-004, LOW) has explicitly switched off the
browser's reflected-XSS filter. A value of 1 (with or without
mode=block) leaves the filter on, and a missing header is the modern
default — neither flags."""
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
    # Satisfy the other missing-header checks so only XSS-004 varies.
    return {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
    }


def test_zero_flags_xss_004():
    headers = _full_headers()
    headers["X-XSS-Protection"] = "0"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    findings = _by_id(scanner, "XSS-004")
    assert len(findings) == 1
    assert findings[0].severity == "LOW"
    assert findings[0].name == "X-XSS-Protection Disabled"
    assert findings[0].category == "Insecure HTTP Headers"
    assert findings[0].cwe == "CWE-693"
    assert "0" in findings[0].evidence
    assert "switched off" in findings[0].evidence
    assert "reflected" in findings[0].impact
    assert findings[0].url == "http://x/"


def test_zero_with_directives_still_flags():
    # "0; mode=block" is still an opt-out: the first directive decides.
    headers = _full_headers()
    headers["X-XSS-Protection"] = "0; mode=block"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert len(_by_id(scanner, "XSS-004")) == 1


def test_zero_with_surrounding_space_flags():
    headers = _full_headers()
    headers["X-XSS-Protection"] = " 0 "
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert len(_by_id(scanner, "XSS-004")) == 1


def test_one_flags_nothing():
    headers = _full_headers()
    headers["X-XSS-Protection"] = "1"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert _by_id(scanner, "XSS-004") == []


def test_one_mode_block_flags_nothing():
    headers = _full_headers()
    headers["X-XSS-Protection"] = "1; mode=block"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert _by_id(scanner, "XSS-004") == []


def test_missing_header_flags_nothing():
    # The header is deprecated; its absence is the modern default.
    module, scanner = _module({"http://x/": Resp("http://x/", _full_headers())})
    module._check_headers()
    assert _by_id(scanner, "XSS-004") == []


def test_zero_on_https_root_flags_too():
    # XSS-004 is not scheme-gated: the filter is off on HTTP and
    # HTTPS alike.
    headers = _full_headers()
    headers["X-XSS-Protection"] = "0"
    headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    module, scanner = _module({
        "https://x/": Resp("https://x/", headers),
    })
    scanner.root = "https://x/"
    module._check_headers()
    assert len(_by_id(scanner, "XSS-004")) == 1
