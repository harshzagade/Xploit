from __future__ import annotations
import base64
import json
import re
from .base import BaseModule
from ..scanner import Finding, HIGH, MEDIUM, LOW


def _decode_jwt_header(token: str) -> "dict | None":
    """Base64url-decode and JSON-parse the first segment of a JWT.

    Returns the header dict, or None when the segment does not decode to a
    JSON object.  Malformed input (bad base64, non-JSON, non-object) always
    returns None — callers must never catch exceptions from this helper.
    """
    try:
        header_seg = token.split(".", 1)[0]
        # Base64url uses - and _ instead of + and /; pad to a multiple of 4
        # so the stdlib decoder accepts it without raising binascii.Error.
        padded = header_seg + "=" * (-len(header_seg) % 4)
        decoded = base64.b64decode(
            padded.replace("-", "+").replace("_", "/")
        )
        obj = json.loads(decoded)
        if not isinstance(obj, dict):
            return None
        return obj
    except Exception:
        return None


# JWT-shaped candidates for the alg=none check. JWT_PATTERN requires 10+
# chars in every segment, so it never matches the canonical unsigned form
# (header.payload. with an empty signature) — this pattern allows the
# third segment to be empty, and the trailing lookahead keeps a short
# trailing run (e.g. header.payload.abc) from matching as a token.
_JWT_UNSIGNED_CANDIDATE_RE = re.compile(
    r'\beyJ[A-Za-z0-9+/=_\-]{10,}\.[A-Za-z0-9+/=_\-]{10,}\.(?:[A-Za-z0-9+/=_\-]{10,})?(?![A-Za-z0-9+/=_\-])'
)


class SensitiveDataModule(BaseModule):
    """Detects sensitive data exposure in responses"""
    name = "Sensitive Data Exposure"
    category = "Sensitive Data"

    # Credit card patterns
    CREDIT_CARD_PATTERNS = [
        re.compile(r'\b(?:4[0-9]{12}(?:[0-9]{3})?)\b'),  # Visa
        re.compile(r'\b(?:5[1-5][0-9]{14})\b'),  # MasterCard
        re.compile(r'\b(?:3[47][0-9]{13})\b'),  # American Express
        re.compile(r'\b(?:6(?:011|5[0-9]{2})[0-9]{12})\b'),  # Discover
    ]

    # SSN patterns
    SSN_PATTERN = re.compile(r'\b\d{3}-\d{2}-\d{4}\b')

    # Private key patterns
    PRIVATE_KEY_PATTERNS = [
        re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |)PRIVATE KEY-----'),
        re.compile(r'-----BEGIN PGP PRIVATE KEY BLOCK-----'),
    ]

    # Database connection strings
    DB_CONNECTION_PATTERNS = [
        re.compile(r'(?i)(?:mysql|postgres|mongodb|redis)://[^\s<>"]+'),
        re.compile(r'(?i)Server=.+?;Database=.+?;(?:User Id|UID)=.+?;Password=.+?;'),
        re.compile(r'(?i)jdbc:[a-z]+://[^\s<>"]+'),
    ]

    # AWS/Cloud credentials
    CLOUD_CREDENTIAL_PATTERNS = [
        re.compile(r'AKIA[0-9A-Z]{16}'),  # AWS Access Key
        re.compile(r'(?i)aws[_\s-]?secret[_\s-]?access[_\s-]?key["\']?\s*[:=]\s*["\']?([A-Za-z0-9/+=]{40})["\']?'),
        re.compile(r'AIza[0-9A-Za-z\-_]{35}'),  # Google API Key
        re.compile(r'sk_live_[0-9a-zA-Z]{24}'),  # Stripe Secret
        re.compile(r'xox[baprs]-[0-9a-zA-Z]{10,48}'),  # Slack Token
    ]

    # Generic hardcoded secret patterns in HTML/JS source
    HARDCODED_SECRET_PATTERNS = [
        # key=value / key: value assignment forms (JS, PHP, Python, JSON, config)
        re.compile(r'(?i)(?:api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?key|secret[_\-]?key|client[_\-]?secret|app[_\-]?secret)\s*[=:]\s*["\']([A-Za-z0-9+/=\-_\.]{8,})["\']'),
        # password/passwd assignments — value is a token (letters, digits
        # and common secret characters) so minified JS code, which is full
        # of spaces, brackets and operators, can never match as a secret
        re.compile(r'(?i)(?:password|passwd|db[_\-]?pass|db[_\-]?password)\s*[=:]\s*["\']([A-Za-z0-9+/=\-_\.!@#$%^&*]{6,})["\']'),
        # token assignments
        re.compile(r'(?i)(?:access[_\-]?token|auth[_\-]?token|bearer[_\-]?token|id[_\-]?token|refresh[_\-]?token)\s*[=:]\s*["\']([A-Za-z0-9+/=\-_\.]{16,})["\']'),
        # localStorage.setItem('apiKeyStr', 'value') — catches JS key storage
        re.compile(r'(?i)(?:setItem|localStorage)\s*\(\s*["\']([^"\']*(?:key|token|secret|api|hash|auth)[^"\']*)["\'][^,]*,\s*["\']([A-Za-z0-9+/=\-_\.]{8,})["\']'),
        # var/const/let apiKey = "value"
        re.compile(r'(?i)(?:var|const|let)\s+(?:[a-z_][a-z0-9_]*)?(?:api[_\-]?key|apikey|secret|token|auth|access[_\-]?key)[a-z0-9_]*\s*=\s*["\']([A-Za-z0-9+/=\-_\.]{8,})["\']'),
    ]

    # JWT tokens (3 base64 segments separated by dots)
    JWT_PATTERN = re.compile(r'\beyJ[A-Za-z0-9+/=_\-]{10,}\.[A-Za-z0-9+/=_\-]{10,}\.[A-Za-z0-9+/=_\-]{10,}\b')

    # Internal IP addresses (not loopback)
    INTERNAL_IP_PATTERN = re.compile(r'\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b')

    # Email addresses (potential PII)
    EMAIL_PATTERN = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')

    # Values to skip — common placeholders that would produce FPs
    _PLACEHOLDER_VALUES = {
        "your_api_key", "your_key", "your_secret", "your_token", "your_password",
        "api_key_here", "secret_here", "changeme", "change_me", "placeholder",
        "example", "test", "demo", "sample", "dummy", "xxx", "yyy", "zzz",
        "xxxxxxxx", "password", "secret", "token", "null", "none", "undefined",
    }

    def run(self):
        for url, response in self.scanner.pages.items():
            self._check_response(url, response)

    def _check_response(self, url, response):
        """Check response for sensitive data"""
        if response is None or not hasattr(response, 'text'):
            return

        text = response.text
        content_type = response.headers.get("Content-Type", "").lower()

        # Skip binary content. JavaScript must be scanned — the hardcoded-secret
        # patterns specifically target JS source (apiKey = ..., localStorage).
        # Responses with no Content-Type header are scanned rather than skipped.
        if content_type and not any(
            x in content_type for x in ("text", "json", "xml", "javascript", "ecmascript")
        ):
            return

        # Check for credit cards
        for pattern in self.CREDIT_CARD_PATTERNS:
            matches = pattern.findall(text)
            if matches:
                # Basic Luhn check to reduce false positives
                for match in matches:
                    if self._luhn_check(match):
                        self.add_finding(Finding(
                            id="SENSDATA-001",
                            name="Credit Card Number Exposure",
                            category="Sensitive Data Exposure",
                            severity=HIGH,
                            confidence="High",
                            url=url,
                            evidence=f"Credit card pattern detected: {match[:6]}******{match[-4:]}",
                            impact="Exposure of credit card numbers violates PCI-DSS and can lead to financial fraud.",
                            remediation="Never expose credit card numbers in responses. Use tokenization.",
                            cwe="CWE-359"
                        ))
                        break  # Report once per page

        # Check for SSN
        ssn_matches = self.SSN_PATTERN.findall(text)
        if ssn_matches:
            self.add_finding(Finding(
                id="SENSDATA-002",
                name="Social Security Number Exposure",
                category="Sensitive Data Exposure",
                severity=HIGH,
                confidence="Medium",
                url=url,
                evidence=f"SSN pattern detected: {ssn_matches[0][:3]}-**-****",
                impact="Exposure of SSNs can lead to identity theft and violates privacy regulations.",
                remediation="Never expose SSNs in responses. Mask sensitive data.",
                cwe="CWE-359"
            ))

        # Check for private keys
        for pattern in self.PRIVATE_KEY_PATTERNS:
            if pattern.search(text):
                self.add_finding(Finding(
                    id="SENSDATA-003",
                    name="Private Key Exposure",
                    category="Sensitive Data Exposure",
                    severity=HIGH,
                    confidence="High",
                    url=url,
                    evidence="Private cryptographic key detected in response",
                    impact="Exposed private keys can be used to impersonate the server or decrypt communications.",
                    remediation="Remove private keys from web-accessible locations immediately.",
                    cwe="CWE-321"
                ))
                break

        # Check for database connection strings
        for pattern in self.DB_CONNECTION_PATTERNS:
            matches = pattern.findall(text)
            if matches:
                self.add_finding(Finding(
                    id="SENSDATA-004",
                    name="Database Connection String Exposure",
                    category="Sensitive Data Exposure",
                    severity=HIGH,
                    confidence="High",
                    url=url,
                    evidence=self._redacted_conn_evidence(matches[0]),
                    impact="Exposed credentials can lead to unauthorized database access.",
                    remediation="Never expose database connection strings. Use environment variables.",
                    cwe="CWE-798"
                ))
                break

        # Check for cloud credentials
        for pattern in self.CLOUD_CREDENTIAL_PATTERNS:
            matches = pattern.findall(text)
            if matches:
                self.add_finding(Finding(
                    id="SENSDATA-005",
                    name="Cloud API Credentials Exposure",
                    category="Sensitive Data Exposure",
                    severity=HIGH,
                    confidence="High",
                    url=url,
                    evidence="Cloud API credential detected",
                    impact="Exposed cloud credentials can lead to unauthorized access to cloud resources and data breaches.",
                    remediation="Rotate exposed credentials immediately. Use secret management services.",
                    cwe="CWE-798"
                ))
                break

        # Check for hardcoded secrets in page/JS source
        for pattern in self.HARDCODED_SECRET_PATTERNS:
            for match in pattern.finditer(text):
                # For multi-group patterns (setItem), value is the last group
                value = match.group(match.lastindex) if match.lastindex else match.group(0)
                if value.lower() in self._PLACEHOLDER_VALUES:
                    continue
                if sum(c.isalnum() for c in value) < 6:
                    continue
                masked = value[:4] + "*" * min(8, len(value) - 4)
                snippet = match.group(0)[:80].replace(value, masked)
                self.add_finding(Finding(
                    id="SENSDATA-007",
                    name="Hardcoded Secret in Page Source",
                    category="Sensitive Data Exposure",
                    severity=HIGH,
                    confidence="Medium",
                    url=url,
                    evidence=f"Secret pattern found in source: {snippet}",
                    impact="Hardcoded secrets embedded in page source are visible to any user who views source. Attackers can extract and abuse them without further exploitation.",
                    remediation="Move secrets server-side. Never embed API keys, passwords, or tokens in client-visible HTML or JavaScript.",
                    cwe="CWE-798"
                ))
                break  # One finding per pattern per page

        # Check for JWT tokens in page source
        jwt_matches = self.JWT_PATTERN.findall(text)
        if jwt_matches:
            self.add_finding(Finding(
                id="SENSDATA-008",
                name="JWT Token Exposed in Page Source",
                category="Sensitive Data Exposure",
                severity=HIGH,
                confidence="Medium",
                url=url,
                evidence="JWT token found in response (token redacted)",
                impact="A JWT in page source may be a valid session or API token. If not expired or bound to an IP, an attacker can reuse it to impersonate the user.",
                remediation="Never embed tokens in page source. Deliver session tokens only via Set-Cookie with HttpOnly.",
                cwe="CWE-522"
            ))

        # Check each JWT-shaped token in the page for an unsigned header.
        # This scans with its own pattern, not jwt_matches: canonical
        # alg=none tokens carry an EMPTY signature segment, which
        # JWT_PATTERN never matches. Libraries that fail open on alg=none
        # accept a crafted token with any payload and no valid signature,
        # allowing full identity forgery. Compare case-insensitively: the
        # JWT spec says "none" lowercase, but vulnerable libraries often
        # accept "None" or "NONE" too — and a non-string alg value must
        # never raise, so the type is checked before .lower().
        for token in _JWT_UNSIGNED_CANDIDATE_RE.findall(text):
            header = _decode_jwt_header(token)
            if header is None:
                continue
            alg = header.get("alg")
            if isinstance(alg, str) and alg.lower() == "none":
                self.add_finding(Finding(
                    id="SENSDATA-010",
                    name="Unsigned JWT Token in Page Source",
                    category="Sensitive Data Exposure",
                    severity=HIGH,
                    confidence="High",
                    url=url,
                    evidence='JWT with alg "none" (unsigned) found in response (token redacted)',
                    impact=(
                        "An unsigned JWT is accepted by any library that fails open on "
                        'alg "none", allowing an attacker to forge arbitrary claims '
                        "(subject, roles, expiry) with no cryptographic material."
                    ),
                    remediation=(
                        'Reject alg "none" in every JWT validation path and require a '
                        "signed algorithm (HS256, RS256, ES256). Never embed tokens in "
                        "page source."
                    ),
                    cwe="CWE-327",
                ))
                break  # At most one SENSDATA-010 per page

        # Check for internal IP addresses leaking in page source
        ip_matches = self.INTERNAL_IP_PATTERN.findall(text)
        if ip_matches:
            unique_ips = list(dict.fromkeys(ip_matches))[:3]
            self.add_finding(Finding(
                id="SENSDATA-009",
                name="Internal IP Address Disclosure",
                category="Information Disclosure",
                severity=LOW,
                confidence="Medium",
                url=url,
                evidence=f"Internal IP(s) found in response: {', '.join(unique_ips)}",
                impact="Internal IP ranges help attackers map the private network and identify targets for lateral movement.",
                remediation="Remove internal hostnames and IP addresses from client-visible responses.",
                cwe="CWE-200"
            ))

        # Check for excessive email addresses (PII).
        # Threshold of 50 avoids flagging normal team/contact/docs pages that
        # legitimately list a handful of addresses. More than 50 unique
        # addresses in rendered content suggests an unintended data dump
        # or missing access control.
        # JSON APIs are excluded because returning records may be intentional.
        media_type = content_type.lower().split(";", 1)[0].strip()
        is_json = (
            "application/json" in media_type
            or media_type.endswith("+json")
        )
        email_matches = {
            email.lower()
            for email in self.EMAIL_PATTERN.findall(text)
        } if not is_json else set()
        if len(email_matches) > 50:
            self.add_finding(Finding(
                id="SENSDATA-006",
                name="Excessive Email Address Exposure (PII)",
                category="Sensitive Data Exposure",
                severity=MEDIUM,
                confidence="Medium",
                url=url,
                evidence=f"Found {len(email_matches)} email addresses in a single response",
                impact="Bulk email exposure may violate privacy regulations (GDPR, CCPA) and enable targeted phishing.",
                remediation="Implement pagination and access controls for endpoints returning user data.",
                cwe="CWE-359"
            ))

    def _redacted_conn_evidence(self, match: str) -> str:
        """Describe a DB connection string without embedding secrets in evidence.

        Raw connection-string text (including partial passwords) must never
        reach reports — only field names are shown, the secret portion redacted.
        """
        fields = [f.strip() for f in dict.fromkeys(
            f for f in re.findall(r"(?i)\b([a-z][a-z0-9 _]{1,20})\s*=", match)
        )]
        if "://" in match:
            scheme = match.split("://", 1)[0].split(":")[-1]
            fields.insert(0, f"{scheme} URL")
        detail = ", ".join(fields) if fields else "connection string"
        return f"Database connection string detected (fields: {detail}; secret redacted)"

    def _luhn_check(self, card_number):
        """Validate credit card using Luhn algorithm to reduce false positives"""
        try:
            digits = [int(d) for d in card_number.replace('-', '').replace(' ', '')]
            checksum = 0
            odd = True
            for digit in reversed(digits):
                if not odd:
                    digit *= 2
                    if digit > 9:
                        digit -= 9
                checksum += digit
                odd = not odd
            return checksum % 10 == 0
        except:
            return False
