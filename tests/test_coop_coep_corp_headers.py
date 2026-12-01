"""Missing COOP / COEP / CORP headers (HDR-COOP, HDR-COEP, HDR-CORP)."""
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


def _full_headers():
    # Satisfy every missing-header check so only the new findings vary.
    return {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
    }


def _by_id(scanner, fid):
    return [f for f in scanner.findings if f.id == fid]


def test_missing_all_three_flags_each():
    module, scanner = _module({
        "http://x/": Resp("http://x/", {
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
        }),
    })
    module._check_headers()
    for fid, name in (
        ("HDR-COOP", "Missing Cross-Origin-Opener-Policy"),
        ("HDR-COEP", "Missing Cross-Origin-Embedder-Policy"),
        ("HDR-CORP", "Missing Cross-Origin-Resource-Policy"),
    ):
        found = _by_id(scanner, fid)
        assert len(found) == 1
        assert found[0].severity == "INFO"
        assert found[0].name == name
        assert found[0].category == "Insecure HTTP Headers"
        assert found[0].cwe == "CWE-693"
        assert found[0].url == "http://x/"
    assert "cross-origin-opener-policy" in _by_id(scanner, "HDR-COOP")[0].evidence
    assert "cross-origin-embedder-policy" in _by_id(scanner, "HDR-COEP")[0].evidence
    assert "cross-origin-resource-policy" in _by_id(scanner, "HDR-CORP")[0].evidence
    assert "browsing context group" in _by_id(scanner, "HDR-COOP")[0].impact
    assert "cross-origin isolation" in _by_id(scanner, "HDR-COEP")[0].impact
    assert "embed it" in _by_id(scanner, "HDR-CORP")[0].impact


def test_present_all_three_flags_nothing():
    module, scanner = _module({
        "http://x/": Resp("http://x/", _full_headers()),
    })
    module._check_headers()
    assert _by_id(scanner, "HDR-COOP") == []
    assert _by_id(scanner, "HDR-COEP") == []
    assert _by_id(scanner, "HDR-CORP") == []


def test_each_header_independent():
    # Only COOP present: COEP and CORP still flag, COOP does not.
    module, scanner = _module({
        "http://x/": Resp("http://x/", {
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "Cross-Origin-Opener-Policy": "same-origin",
        }),
    })
    module._check_headers()
    assert _by_id(scanner, "HDR-COOP") == []
    assert len(_by_id(scanner, "HDR-COEP")) == 1
    assert len(_by_id(scanner, "HDR-CORP")) == 1

    # Only COEP present.
    module, scanner = _module({
        "http://x/": Resp("http://x/", {
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "Cross-Origin-Embedder-Policy": "require-corp",
        }),
    })
    module._check_headers()
    assert len(_by_id(scanner, "HDR-COOP")) == 1
    assert _by_id(scanner, "HDR-COEP") == []
    assert len(_by_id(scanner, "HDR-CORP")) == 1

    # Only CORP present.
    module, scanner = _module({
        "http://x/": Resp("http://x/", {
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "Cross-Origin-Resource-Policy": "same-origin",
        }),
    })
    module._check_headers()
    assert len(_by_id(scanner, "HDR-COOP")) == 1
    assert len(_by_id(scanner, "HDR-COEP")) == 1
    assert _by_id(scanner, "HDR-CORP") == []


def test_header_names_match_case_insensitively():
    module, scanner = _module({
        "http://x/": Resp("http://x/", {
            "content-security-policy": "default-src 'self'",
            "X-CONTENT-TYPE-OPTIONS": "nosniff",
            "cross-origin-opener-policy": "same-origin",
            "CROSS-ORIGIN-EMBEDDER-POLICY": "require-corp",
            "Cross-Origin-Resource-Policy": "same-origin",
        }),
    })
    module._check_headers()
    assert _by_id(scanner, "HDR-COOP") == []
    assert _by_id(scanner, "HDR-COEP") == []
    assert _by_id(scanner, "HDR-CORP") == []


def test_no_root_page_flags_nothing():
    module, scanner = _module({})
    module._check_headers()
    assert _by_id(scanner, "HDR-COOP") == []
    assert _by_id(scanner, "HDR-COEP") == []
    assert _by_id(scanner, "HDR-CORP") == []


def test_new_findings_do_not_break_existing_header_checks():
    # A bare root page still gets the established findings alongside
    # the three new ones — one finding per missing header.
    module, scanner = _module({
        "http://x/": Resp("http://x/", {}),
    })
    module._check_headers()
    assert len(_by_id(scanner, "HDR-CSP")) == 1
    assert len(_by_id(scanner, "HDR-XCTO")) == 1
    assert len(_by_id(scanner, "HDR-RP")) == 1
    assert len(_by_id(scanner, "HDR-PP")) == 1
    assert len(_by_id(scanner, "HDR-COOP")) == 1
    assert len(_by_id(scanner, "HDR-COEP")) == 1
    assert len(_by_id(scanner, "HDR-CORP")) == 1
