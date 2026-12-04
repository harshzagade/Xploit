"""Unsigned JWT detection: SENSDATA-010 fires when a JWT whose header
carries alg=none (case-insensitive) appears in page source.  SENSDATA-008
still fires for every JWT regardless of algorithm.  Tokens are never
reproduced in evidence.  _decode_jwt_header is unit-testable independently.
"""
from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

from xploit.modules.sensitive_data import SensitiveDataModule, _decode_jwt_header
from xploit.scanner import HIGH


# ---------------------------------------------------------------------------
# Minimal test infrastructure
# ---------------------------------------------------------------------------

class Resp:
    """Minimal requests.Response stand-in."""
    def __init__(self, text="", status_code=200, headers=None, url="http://x/page"):
        self.text = text
        self.status_code = status_code
        self.ok = 200 <= status_code < 300
        self.headers = headers or {"Content-Type": "text/html"}
        self.url = url
        self.content = text.encode()
        self.raw = SimpleNamespace(headers={})


class FakeScanner:
    """Minimal scanner stub for SensitiveDataModule.

    BaseModule.add_finding() needs a real lock and the on_finding hook
    (plus _finding_keys, which BaseModule.__init__ creates itself).
    """
    def __init__(self, pages=None):
        self.pages = pages or {}
        self.findings = []
        self.mode = "active"
        self._lock = threading.Lock()
        self.on_finding = None


# ---------------------------------------------------------------------------
# Token fixtures
#
# eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0  = {"alg":"none","typ":"JWT"}  (27 chars)
# eyJzdWIiOiIxMjM0NTY3ODkwIn0           = {"sub":"1234567890"}        (25 chars)
# Empty signature segment must still be present so the token is 3-segment.
#
# eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 = {"alg":"HS256","typ":"JWT"} (36 chars)
# SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c              (HS256 sig, 43 chars)
# ---------------------------------------------------------------------------

UNSIGNED_JWT = (
    "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"   # header: alg=none
    ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"           # payload: sub=1234567890
    "."                                        # empty signature
)

# Same unsigned header with a dummy signature: matches JWT_PATTERN, so
# SENSDATA-008 fires for it as well as SENSDATA-010.
UNSIGNED_JWT_WITH_SIG = (
    "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"
    ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
    ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)

HS256_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"  # header: alg=HS256
    ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"           # payload
    ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"  # signature
)

# A string shaped like a JWT but whose header segment is not valid base64/JSON.
MALFORMED_JWT = (
    "eyJNT1RWQUxJRF9CQVNFNjQ"               # truncated / not valid JSON when decoded
    ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
    ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)


def _run(page_text: str, url: str = "http://x/page") -> list:
    """Run SensitiveDataModule._check_response on a single page."""
    scanner = FakeScanner()
    resp = Resp(text=page_text, url=url)
    SensitiveDataModule(scanner)._check_response(url, resp)
    return scanner.findings


# ---------------------------------------------------------------------------
# SENSDATA-010 positive case
# ---------------------------------------------------------------------------

class TestUnsignedJWT:
    def test_unsigned_jwt_flags_sensdata_010(self):
        findings = _run(f"page content {UNSIGNED_JWT} end")
        ids = [f.id for f in findings]
        assert "SENSDATA-010" in ids

    def test_unsigned_jwt_010_is_high(self):
        findings = _run(f"page content {UNSIGNED_JWT} end")
        f = next(f for f in findings if f.id == "SENSDATA-010")
        assert f.severity == HIGH

    def test_unsigned_jwt_010_cwe_327(self):
        findings = _run(f"page content {UNSIGNED_JWT} end")
        f = next(f for f in findings if f.id == "SENSDATA-010")
        assert f.cwe == "CWE-327"

    def test_unsigned_jwt_010_evidence_names_alg_none(self):
        findings = _run(f"page content {UNSIGNED_JWT} end")
        f = next(f for f in findings if f.id == "SENSDATA-010")
        assert 'alg "none"' in f.evidence

    def test_unsigned_jwt_010_evidence_contains_no_token_fragment(self):
        # No segment of the actual token may appear in evidence.
        findings = _run(f"page content {UNSIGNED_JWT} end")
        f = next(f for f in findings if f.id == "SENSDATA-010")
        for segment in UNSIGNED_JWT.split("."):
            if segment:  # skip the empty signature segment
                assert segment not in f.evidence

    def test_unsigned_jwt_010_exactly_one_per_page(self):
        # Even two unsigned JWTs on the same page produce one finding.
        findings = _run(f"{UNSIGNED_JWT} and again {UNSIGNED_JWT}")
        assert len([f for f in findings if f.id == "SENSDATA-010"]) == 1

    def test_empty_signature_token_does_not_fire_sensdata_008(self):
        # JWT_PATTERN needs 10+ chars in every segment, so the canonical
        # empty-signature form is SENSDATA-010's case, not 008's.
        findings = _run(f"page content {UNSIGNED_JWT} end")
        assert all(f.id != "SENSDATA-008" for f in findings)

    def test_unsigned_jwt_with_dummy_sig_fires_both_findings(self):
        # With a dummy signature the token matches JWT_PATTERN too, so
        # both SENSDATA-008 and SENSDATA-010 fire for the same token.
        findings = _run(f"page content {UNSIGNED_JWT_WITH_SIG} end")
        assert any(f.id == "SENSDATA-008" for f in findings)
        assert any(f.id == "SENSDATA-010" for f in findings)


# ---------------------------------------------------------------------------
# SENSDATA-010 negative cases
# ---------------------------------------------------------------------------

class TestSignedJWT:
    def test_hs256_jwt_does_not_flag_sensdata_010(self):
        findings = _run(f"page content {HS256_JWT} end")
        assert all(f.id != "SENSDATA-010" for f in findings)

    def test_hs256_jwt_still_flags_sensdata_008(self):
        findings = _run(f"page content {HS256_JWT} end")
        assert any(f.id == "SENSDATA-008" for f in findings)


class TestMalformedJWT:
    def test_malformed_header_does_not_flag_sensdata_010(self):
        findings = _run(f"page content {MALFORMED_JWT} end")
        assert all(f.id != "SENSDATA-010" for f in findings)

    def test_malformed_header_still_flags_sensdata_008(self):
        # JWT_PATTERN still matches the shape; only SENSDATA-010 is skipped.
        findings = _run(f"page content {MALFORMED_JWT} end")
        assert any(f.id == "SENSDATA-008" for f in findings)

    def test_malformed_header_does_not_raise(self):
        # _check_response must not propagate any exception from bad base64/JSON.
        try:
            _run(f"page content {MALFORMED_JWT} end")
        except Exception as exc:
            pytest.fail(f"_check_response raised unexpectedly: {exc}")

    def test_non_string_alg_does_not_raise(self):
        # A header like {"alg": 123} is valid JSON: the alg comparison
        # must skip it instead of raising on .lower().
        import base64, json
        header = json.dumps({"alg": 123, "typ": "JWT"}).encode()
        seg = base64.b64encode(header).decode().rstrip("=").replace("+", "-").replace("/", "_")
        token = f"{seg}.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        findings = _run(f"page {token} end")
        assert all(f.id != "SENSDATA-010" for f in findings)


class TestNoJWT:
    def test_page_with_no_jwt_flags_neither(self):
        findings = _run("ordinary page with no tokens at all")
        assert all(f.id not in ("SENSDATA-008", "SENSDATA-010") for f in findings)


# ---------------------------------------------------------------------------
# Case-insensitive alg matching
# ---------------------------------------------------------------------------

class TestAlgCaseInsensitive:
    @pytest.mark.parametrize("alg_value", ["none", "None", "NONE", "nOnE"])
    def test_alg_none_variants_flag(self, alg_value):
        import base64, json
        header = json.dumps({"alg": alg_value, "typ": "JWT"}).encode()
        # Encode to base64url (no padding, replace + and /)
        seg = base64.b64encode(header).decode().rstrip("=").replace("+", "-").replace("/", "_")
        payload_seg = "eyJzdWIiOiIxMjM0NTY3ODkwIn0"
        token = f"{seg}.{payload_seg}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        findings = _run(f"page {token} end")
        assert any(f.id == "SENSDATA-010" for f in findings), (
            f"Expected SENSDATA-010 for alg={alg_value!r}"
        )


# ---------------------------------------------------------------------------
# _decode_jwt_header unit tests
# ---------------------------------------------------------------------------

class TestDecodeJwtHeader:
    def test_valid_unsigned_header_returns_dict(self):
        result = _decode_jwt_header(UNSIGNED_JWT)
        assert isinstance(result, dict)
        assert result.get("alg") == "none"
        assert result.get("typ") == "JWT"

    def test_valid_hs256_header_returns_dict(self):
        result = _decode_jwt_header(HS256_JWT)
        assert isinstance(result, dict)
        assert result.get("alg") == "HS256"

    def test_garbage_string_returns_none(self):
        assert _decode_jwt_header("notavalidjwtatall") is None

    def test_non_json_base64_returns_none(self):
        import base64
        # Valid base64url that decodes to non-JSON bytes
        raw = base64.b64encode(b"\xff\xfe\xfd").decode().replace("+", "-").replace("/", "_").rstrip("=")
        token = f"{raw}.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        assert _decode_jwt_header(token) is None

    def test_json_array_header_returns_none(self):
        import base64, json
        # A JSON array is valid JSON but not an object
        seg = base64.b64encode(json.dumps([1, 2, 3]).encode()).decode().rstrip("=")
        token = f"{seg}.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        assert _decode_jwt_header(token) is None

    def test_empty_string_returns_none(self):
        assert _decode_jwt_header("") is None

    def test_missing_dot_returns_none(self):
        # No dot means no second segment; split still works but decoded header
        # may not be valid JWT header JSON
        assert _decode_jwt_header("completelyflat") is None
