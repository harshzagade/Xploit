"""HSTS max-age audit: an HTTPS root that sends Strict-Transport-Security
with max-age under 6 months, or without includeSubDomains, is flagged
(HDR-HSTS-002, LOW). A missing or unparseable max-age flags too, since it
cannot be trusted to pin anything. A strong policy, a missing header
(HDR-HSTS covers that), or an HTTP root flags nothing."""
from xploit.modules.general import GeneralModule
from xploit.scanner import WebScanner


class Resp:
    def __init__(self, url, headers):
        self.url = url
        self.headers = headers


def _module(pages, root="https://x/"):
    scanner = WebScanner(root, mode="passive", depth=0, max_pages=16)
    scanner.root = root
    scanner.pages = pages
    return GeneralModule(scanner), scanner


def _by_id(scanner, fid):
    return [f for f in scanner.findings if f.id == fid]


def _headers(hsts):
    # Satisfy every other missing-header check so only the HSTS
    # findings vary.
    headers = {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    }
    if hsts is not None:
        headers["Strict-Transport-Security"] = hsts
    return headers


def test_strong_policy_flags_nothing():
    module, scanner = _module({
        "https://x/": Resp("https://x/", _headers(
            "max-age=31536000; includeSubDomains")),
    })
    module._check_headers()
    assert _by_id(scanner, "HDR-HSTS-002") == []
    assert _by_id(scanner, "HDR-HSTS") == []


def test_short_max_age_flags():
    module, scanner = _module({
        "https://x/": Resp("https://x/", _headers(
            "max-age=86400; includeSubDomains")),
    })
    module._check_headers()
    findings = _by_id(scanner, "HDR-HSTS-002")
    assert len(findings) == 1
    assert findings[0].severity == "LOW"
    assert findings[0].name == "Weak Strict-Transport-Security"
    assert findings[0].category == "Insecure HTTP Headers"
    assert findings[0].cwe == "CWE-319"
    assert "86400" in findings[0].evidence
    assert "under 6 months" in findings[0].evidence
    assert findings[0].url == "https://x/"
    assert _by_id(scanner, "HDR-HSTS") == []


def test_missing_include_subdomains_flags():
    module, scanner = _module({
        "https://x/": Resp("https://x/", _headers("max-age=31536000")),
    })
    module._check_headers()
    findings = _by_id(scanner, "HDR-HSTS-002")
    assert len(findings) == 1
    assert "includeSubDomains" in findings[0].evidence
    assert "max-age" not in findings[0].evidence.split("—")[1]


def test_both_weaknesses_name_both_reasons():
    module, scanner = _module({
        "https://x/": Resp("https://x/", _headers("max-age=1000")),
    })
    module._check_headers()
    findings = _by_id(scanner, "HDR-HSTS-002")
    assert len(findings) == 1
    assert "1000" in findings[0].evidence
    assert "includeSubDomains" in findings[0].evidence


def test_missing_max_age_flags():
    module, scanner = _module({
        "https://x/": Resp("https://x/", _headers("includeSubDomains")),
    })
    module._check_headers()
    findings = _by_id(scanner, "HDR-HSTS-002")
    assert len(findings) == 1
    assert "no valid max-age" in findings[0].evidence


def test_unparseable_max_age_flags():
    module, scanner = _module({
        "https://x/": Resp("https://x/", _headers(
            "max-age=soon; includeSubDomains")),
    })
    module._check_headers()
    findings = _by_id(scanner, "HDR-HSTS-002")
    assert len(findings) == 1
    assert "no valid max-age" in findings[0].evidence


def test_zero_max_age_flags():
    # max-age=0 clears the pin, so it is the weakest possible value.
    module, scanner = _module({
        "https://x/": Resp("https://x/", _headers(
            "max-age=0; includeSubDomains")),
    })
    module._check_headers()
    assert len(_by_id(scanner, "HDR-HSTS-002")) == 1


def test_missing_hsts_flags_only_hdr_hsts():
    module, scanner = _module({
        "https://x/": Resp("https://x/", _headers(None)),
    })
    module._check_headers()
    assert _by_id(scanner, "HDR-HSTS-002") == []
    assert len(_by_id(scanner, "HDR-HSTS")) == 1


def test_http_root_with_weak_hsts_flags_nothing():
    # The HSTS checks are HTTPS-gated: HSTS means nothing over HTTP.
    module, scanner = _module({
        "http://x/": Resp("http://x/", _headers("max-age=86400")),
    }, root="http://x/")
    module._check_headers()
    assert _by_id(scanner, "HDR-HSTS-002") == []
    assert _by_id(scanner, "HDR-HSTS") == []
