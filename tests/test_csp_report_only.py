"""CSP report-only audit: a page that sends only
Content-Security-Policy-Report-Only (CSP-003, INFO) has no enforced
policy — a report-only policy is never enforced, so the site has no
CSP in practice. Pages with an enforced CSP, or with neither header,
are not flagged."""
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
    # Satisfy every missing-header check so only the new findings vary.
    return {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    }


def test_report_only_only_flags_csp_003():
    module, scanner = _module({
        "http://x/": Resp("http://x/", {
            "Content-Security-Policy-Report-Only": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        }),
    })
    module._check_headers()
    findings = _by_id(scanner, "CSP-003")
    assert len(findings) == 1
    assert findings[0].severity == "INFO"
    assert findings[0].name == "Report-Only CSP With No Enforced Policy"
    assert findings[0].category == "Content Security Policy"
    assert findings[0].cwe == "CWE-693"
    assert "Report-Only" in findings[0].evidence
    assert "no enforced" in findings[0].evidence
    assert "never enforced" in findings[0].impact
    assert findings[0].url == "http://x/"
    # The absent enforced header is still a missing-header finding too:
    # HDR-CSP says no enforced policy exists, CSP-003 says the only
    # policy present merely reports.
    assert len(_by_id(scanner, "HDR-CSP")) == 1


def test_enforced_plus_report_only_flags_nothing():
    headers = _full_headers()
    headers["Content-Security-Policy-Report-Only"] = "default-src 'self'"
    module, scanner = _module({"http://x/": Resp("http://x/", headers)})
    module._check_headers()
    assert _by_id(scanner, "CSP-003") == []
    assert _by_id(scanner, "HDR-CSP") == []


def test_enforced_only_flags_nothing():
    module, scanner = _module({"http://x/": Resp("http://x/", _full_headers())})
    module._check_headers()
    assert _by_id(scanner, "CSP-003") == []


def test_neither_header_flags_only_hdr_csp():
    module, scanner = _module({
        "http://x/": Resp("http://x/", {
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        }),
    })
    module._check_headers()
    assert _by_id(scanner, "CSP-003") == []
    assert len(_by_id(scanner, "HDR-CSP")) == 1


def test_report_only_on_https_root_flags_too():
    # CSP-003 is not scheme-gated: a report-only policy is unenforced
    # on HTTP and HTTPS alike.
    module, scanner = _module({
        "https://x/": Resp("https://x/", {
            "Content-Security-Policy-Report-Only": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        }),
    })
    scanner.root = "https://x/"
    module._check_headers()
    assert len(_by_id(scanner, "CSP-003")) == 1
