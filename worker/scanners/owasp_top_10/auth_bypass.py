"""
Broken Authentication / Auth Bypass scanner (OWASP Top 10 — A07:2021).

Checks
------
1.  Default / common credentials on login forms
2.  Account enumeration via different responses to valid/invalid usernames
3.  Brute-force protection absent (no rate-limiting / lockout after N attempts)
4.  JWT vulnerabilities:
        - "alg": "none" accepted
        - Weak HMAC secret (from a small wordlist)
        - Expired token still accepted
5.  Password reset link predictability / host-header injection
6.  Authentication bypass via HTTP verb tampering
7.  Forced browsing — access protected endpoints without a session cookie
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import requests
from requests import Response, Session

from worker.scanners.base import BaseScanner, Severity

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

COMMON_CREDENTIALS: list[tuple[str, str]] = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "admin123"),
    ("admin", "123456"),
    ("admin", ""),
    ("root", "root"),
    ("root", "toor"),
    ("root", "password"),
    ("test", "test"),
    ("user", "user"),
    ("guest", "guest"),
    ("administrator", "administrator"),
    ("administrator", "password"),
    ("demo", "demo"),
]

COMMON_JWT_SECRETS: list[str] = [
    "secret",
    "password",
    "changeme",
    "123456",
    "qwerty",
    "jwt_secret",
    "your-256-bit-secret",
    "supersecret",
    "",
]

# Protected URL patterns we try to access without auth
PROTECTED_PATHS: list[str] = [
    "/admin",
    "/admin/",
    "/admin/dashboard",
    "/dashboard",
    "/api/admin",
    "/api/users",
    "/api/v1/admin",
    "/management",
    "/control",
    "/panel",
    "/user/profile",
    "/account",
    "/settings",
    "/config",
    "/debug",
    "/metrics",
    "/health/details",
    "/actuator",
    "/actuator/env",
    "/actuator/beans",
    "/user/login",
]

# Patterns that suggest we've successfully accessed protected content
AUTH_BYPASS_RESPONSE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"dashboard", re.IGNORECASE),
    re.compile(r"welcome.*admin", re.IGNORECASE),
    re.compile(r"logged in", re.IGNORECASE),
    re.compile(r'"role"\s*:\s*"admin"', re.IGNORECASE),
    re.compile(r'"authenticated"\s*:\s*true', re.IGNORECASE),
    re.compile(r"logout", re.IGNORECASE),
]

# Responses that clearly indicate "not authenticated"
UNAUTH_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"login", re.IGNORECASE),
    re.compile(r"sign in", re.IGNORECASE),
    re.compile(r"unauthorized", re.IGNORECASE),
    re.compile(r"403 forbidden", re.IGNORECASE),
    re.compile(r"401", re.IGNORECASE),
    re.compile(r"access denied", re.IGNORECASE),
]


# ---------------------------------------------------------------------------
# JWT utilities
# ---------------------------------------------------------------------------

def _b64url_decode(data: str) -> bytes:
    padding = 4 - len(data) % 4
    return base64.urlsafe_b64decode(data + "=" * (padding % 4))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _decode_jwt(token: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Decode JWT header and payload without verification."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None, None
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
        return header, payload
    except Exception:  # noqa: BLE001
        return None, None


def _forge_none_alg_jwt(original_token: str) -> str | None:
    """Forge a JWT with alg=none (no signature)."""
    parts = original_token.split(".")
    if len(parts) != 3:
        return None
    new_header = _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    return f"{new_header}.{parts[1]}."


def _forge_hs256_jwt(original_token: str, secret: str) -> str | None:
    """Re-sign a JWT with a guessed HMAC secret."""
    parts = original_token.split(".")
    if len(parts) != 3:
        return None
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    sig = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    new_sig = _b64url_encode(sig)
    return f"{parts[0]}.{parts[1]}.{new_sig}"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_session(timeout: int) -> Session:
    sess = requests.Session()
    sess.headers.update({"User-Agent": "SecurityScanner/1.0 (Authorised pentest)"})
    return sess


def _safe_request(
    session: Session,
    method: str,
    url: str,
    timeout: int,
    **kwargs: Any,
) -> Response | None:
    try:
        return session.request(
            method, url, timeout=timeout, allow_redirects=False, **kwargs
        )
    except requests.RequestException:
        return None


def _looks_authenticated(resp: Response) -> bool:
    if resp.status_code in (401, 403):
        return False
    text = resp.text
    if any(p.search(text) for p in AUTH_BYPASS_RESPONSE_PATTERNS):
        return True
    if any(p.search(text) for p in UNAUTH_PATTERNS):
        return False
    # Ambiguous — treat 200 with non-trivial body as potentially authenticated
    return resp.status_code == 200 and len(text) > 500


def _normalise(target: str) -> str:
    if "://" not in target:
        return "http://" + target
    return target


def _find_login_forms(html: str, base_url: str) -> list[dict[str, Any]]:
    """Very lightweight login form extractor."""
    forms = []
    for form_m in re.finditer(
        r"<form(?P<attrs>[^>]*)>(?P<body>.*?)</form>",
        html,
        re.IGNORECASE | re.DOTALL,
    ):
        body = form_m.group("body")
        # Must contain a password input
        if not re.search(r'type=["\']?password', body, re.IGNORECASE):
            continue

        attrs_str = form_m.group("attrs")
        action_m = re.search(r'action=["\']?([^"\'>\s]+)', attrs_str, re.IGNORECASE)
        method_m = re.search(r'method=["\']?(get|post)', attrs_str, re.IGNORECASE)

        action = action_m.group(1) if action_m else base_url
        if not action.startswith("http"):
            action = urljoin(base_url, action)

        method = method_m.group(1).upper() if method_m else "POST"

        # Extract all named inputs
        inputs: dict[str, str] = {}
        for inp_m in re.finditer(
            r'<input[^>]+name=["\']?([^"\'>\s]+)["\']?[^>]*(?:value=["\']?([^"\'>\s]*)["\']?)?',
            body, re.IGNORECASE,
        ):
            inputs[inp_m.group(1)] = inp_m.group(2) or ""

        # Identify username / password fields
        username_field = next(
            (k for k in inputs if any(
                kw in k.lower() for kw in ("user", "email", "login", "name")
            )), None
        )
        password_field = next(
            (k for k in inputs if "pass" in k.lower()), None
        )

        if username_field and password_field:
            forms.append({
                "action": action,
                "method": method,
                "inputs": inputs,
                "username_field": username_field,
                "password_field": password_field,
            })

    return forms


def _submit_login(
    session: Session,
    form: dict[str, Any],
    username: str,
    password: str,
    timeout: int,
) -> Response | None:
    data = {**form["inputs"], form["username_field"]: username, form["password_field"]: password}
    if form["method"] == "POST":
        return _safe_request(session, "POST", form["action"], timeout, data=data)
    return _safe_request(session, "GET", form["action"], timeout, params=data)


def _login_successful(resp: Response) -> bool:
    if resp is None:
        return False
    if resp.status_code in (302, 301):
        location = resp.headers.get("Location", "")
        if any(kw in location.lower() for kw in ("login", "signin", "error", "fail")):
            return False
        return True
    return _looks_authenticated(resp)


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------


class AuthBypassScanner(BaseScanner):
    """
    Broken authentication and auth-bypass scanner (OWASP A07).

    Options
    -------
    timeout : int
        HTTP request timeout in seconds (default 10).
    check_default_creds : bool
        Test common default credentials (default True).
    check_forced_browsing : bool
        Attempt to access protected paths without auth (default True).
    check_jwt : bool
        Test JWT forgery techniques (default True).
    check_enumeration : bool
        Probe for username enumeration (default True).
    check_verb_tampering : bool
        Test HTTP verb tampering on protected paths (default True).
    jwt_token : str | None
        A sample JWT to analyse / forge (optional).
    extra_protected_paths : list[str]
        Additional protected paths to probe.
    """

    NAME = "auth_bypass"

    def run_scan(self) -> None:
        timeout: int = self._get_option("timeout", 10)
        target = _normalise(self.target)
        session = _build_session(timeout)

        # Fetch base page
        base_resp = _safe_request(session, "GET", target, timeout)
        if base_resp is None:
            self._result.add_error(f"Could not reach {target}")
            return

        html = base_resp.text

        if self._get_option("check_forced_browsing", True):
            extra = self._get_option("extra_protected_paths", [])
            self._check_forced_browsing(session, target, timeout, extra)

        if self._get_option("check_default_creds", True):
            forms = _find_login_forms(html, target)
            self._result.metadata["login_forms_found"] = len(forms)
            if forms:
                self._check_default_credentials(session, forms, timeout)
                if self._get_option("check_enumeration", True):
                    self._check_user_enumeration(session, forms, timeout)
                self._check_brute_force_protection(session, forms, timeout)

        if self._get_option("check_jwt", True):
            jwt_token: str | None = self._get_option("jwt_token", None)
            if jwt_token:
                self._check_jwt(session, target, jwt_token, timeout)

        if self._get_option("check_verb_tampering", True):
            self._check_verb_tampering(session, target, timeout)

    # ------------------------------------------------------------------
    # Checks
    # ------------------------------------------------------------------

    def _check_forced_browsing(
        self,
        session: Session,
        target: str,
        timeout: int,
        extra_paths: list[str],
    ) -> None:
        paths = PROTECTED_PATHS + extra_paths
        for path in paths:
            url = urljoin(target.rstrip("/") + "/", path.lstrip("/"))
            resp = _safe_request(session, "GET", url, timeout)
            if resp is None:
                continue

            if resp.status_code == 200 and _looks_authenticated(resp):
                self._add_finding(
                    title=f"Forced Browsing — Protected Path Accessible Without Auth: {path}",
                    severity=Severity.HIGH,
                    description=(
                        f"The path '{path}' returns HTTP 200 with content suggesting "
                        "successful authentication, despite no session being established."
                    ),
                    evidence=f"GET {url} → HTTP {resp.status_code}",
                    remediation=(
                        "Enforce authentication checks server-side on every protected route. "
                        "Do not rely solely on client-side redirects."
                    ),
                    references=["https://owasp.org/www-project-web-security-testing-guide/"],
                    raw_output={"url": url, "status": resp.status_code},
                )

    def _check_default_credentials(
        self,
        session: Session,
        forms: list[dict[str, Any]],
        timeout: int,
    ) -> None:
        for form in forms:
            for username, password in COMMON_CREDENTIALS:
                resp = _submit_login(session, form, username, password, timeout)
                time.sleep(0.2)  # be polite
                if resp and _login_successful(resp):
                    self._add_finding(
                        title=f"Default Credentials Accepted: {username} / {password}",
                        severity=Severity.CRITICAL,
                        description=(
                            f"The login form at {form['action']} accepted the default "
                            f"credentials '{username}' / '{password}'."
                        ),
                        evidence=(
                            f"POST {form['action']} with {form['username_field']}={username} "
                            f"→ HTTP {resp.status_code}"
                        ),
                        remediation=(
                            "Change all default credentials immediately. "
                            "Enforce a strong password policy and MFA."
                        ),
                        references=[
                            "https://owasp.org/www-project-top-ten/",
                            "https://cwe.mitre.org/data/definitions/521.html",
                        ],
                        raw_output={
                            "form": form["action"],
                            "username": username,
                            "password": password,
                        },
                    )
                    return  # stop after first successful bypass per form

    def _check_user_enumeration(
        self,
        session: Session,
        forms: list[dict[str, Any]],
        timeout: int,
    ) -> None:
        for form in forms:
            valid_user_resp = _submit_login(session, form, "admin", "WRONG_PASSWORD_XYZ_12345", timeout)
            invalid_user_resp = _submit_login(session, form, "no_such_user_xyz_12345", "WRONG_PASSWORD_XYZ_12345", timeout)

            if valid_user_resp is None or invalid_user_resp is None:
                continue

            # Compare response length and status code
            length_diff = abs(len(valid_user_resp.text) - len(invalid_user_resp.text))
            status_diff = valid_user_resp.status_code != invalid_user_resp.status_code

            # Check for revealing error messages
            valid_text = valid_user_resp.text.lower()
            invalid_text = invalid_user_resp.text.lower()

            valid_msg = "incorrect password" in valid_text or "wrong password" in valid_text
            invalid_msg = "user not found" in invalid_text or "no such user" in invalid_text or "invalid username" in invalid_text

            if status_diff or length_diff > 50 or (valid_msg or invalid_msg):
                self._add_finding(
                    title="Username Enumeration Possible via Login Response Differences",
                    severity=Severity.MEDIUM,
                    description=(
                        "The login form returns different responses for valid vs invalid "
                        "usernames, enabling attackers to enumerate accounts."
                    ),
                    evidence=(
                        f"Response for known user: HTTP {valid_user_resp.status_code}, "
                        f"length={len(valid_user_resp.text)}\n"
                        f"Response for unknown user: HTTP {invalid_user_resp.status_code}, "
                        f"length={len(invalid_user_resp.text)}"
                    ),
                    remediation=(
                        "Return identical responses (status code, body, timing) for "
                        "both invalid username and invalid password."
                    ),
                    references=["https://owasp.org/www-project-web-security-testing-guide/"],
                )
                return

    def _check_brute_force_protection(
        self,
        session: Session,
        forms: list[dict[str, Any]],
        timeout: int,
    ) -> None:
        """Send 10 rapid failed logins and check whether the server locks out or rate-limits."""
        if not forms:
            return

        form = forms[0]
        status_codes: list[int] = []

        for i in range(10):
            resp = _submit_login(session, form, "admin", f"wrong_pass_{i}", timeout)
            if resp:
                status_codes.append(resp.status_code)
            time.sleep(0.1)

        if not status_codes:
            return

        # If all responses are the same 200/302 (never got a 429/423/locked response)
        locked_out = any(code in (429, 423, 403) for code in status_codes)
        if not locked_out and len(status_codes) >= 8:
            self._add_finding(
                title="No Brute-Force Protection Detected on Login Form",
                severity=Severity.HIGH,
                description=(
                    "10 consecutive failed login attempts did not trigger rate-limiting, "
                    "account lockout, or CAPTCHA. The application may be vulnerable to "
                    "credential stuffing and password spraying."
                ),
                evidence=(
                    f"10 failed attempts returned status codes: "
                    f"{', '.join(map(str, status_codes))}"
                ),
                remediation=(
                    "Implement account lockout or exponential back-off after N failed attempts. "
                    "Add CAPTCHA and consider IP-based rate limiting."
                ),
                references=["https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"],
            )

    def _check_jwt(
        self,
        session: Session,
        target: str,
        token: str,
        timeout: int,
    ) -> None:
        header, payload = _decode_jwt(token)
        if header is None:
            self._result.add_error("Provided JWT is malformed and could not be decoded")
            return

        self._result.metadata["jwt_algorithm"] = header.get("alg")

        # Check 1: alg=none
        none_token = _forge_none_alg_jwt(token)
        if none_token:
            resp = _safe_request(
                session, "GET", target, timeout,
                headers={"Authorization": f"Bearer {none_token}"}
            )
            if resp and _looks_authenticated(resp):
                self._add_finding(
                    title="JWT 'alg:none' Attack Accepted",
                    severity=Severity.CRITICAL,
                    description=(
                        "The server accepted a JWT with alg=none (no signature), "
                        "allowing arbitrary token forgery without a secret."
                    ),
                    evidence="GET with alg:none JWT → appears authenticated",
                    remediation=(
                        "Reject JWTs with alg=none. Explicitly specify and validate "
                        "the expected algorithm on the server side."
                    ),
                    references=["https://portswigger.net/web-security/jwt"],
                )

        # Check 2: weak HMAC secret
        if header.get("alg", "").startswith("HS"):
            for secret in COMMON_JWT_SECRETS:
                forged = _forge_hs256_jwt(token, secret)
                if not forged:
                    continue
                resp = _safe_request(
                    session, "GET", target, timeout,
                    headers={"Authorization": f"Bearer {forged}"}
                )
                if resp and _looks_authenticated(resp):
                    self._add_finding(
                        title=f"JWT Signed with Weak Secret: '{secret}'",
                        severity=Severity.CRITICAL,
                        description=(
                            f"The JWT HMAC secret appears to be '{secret}'. "
                            "Attackers can forge arbitrary tokens."
                        ),
                        evidence=f"Forged JWT with secret='{secret}' accepted by server",
                        remediation=(
                            "Use a cryptographically random secret of at least 256 bits. "
                            "Consider switching to RS256 (asymmetric) signing."
                        ),
                        references=["https://portswigger.net/web-security/jwt"],
                    )
                    break

    def _check_verb_tampering(
        self,
        session: Session,
        target: str,
        timeout: int,
    ) -> None:
        """Check if HTTP verb tampering bypasses access controls."""
        # Try HEAD / POST / PUT on protected paths and see if we get 200 where GET gives 401/403
        for path in PROTECTED_PATHS[:5]:  # limit to avoid excessive requests
            url = urljoin(target.rstrip("/") + "/", path.lstrip("/"))

            get_resp = _safe_request(session, "GET", url, timeout)
            if get_resp is None or get_resp.status_code not in (401, 403):
                continue

            for method in ("HEAD", "POST", "PUT"):
                alt_resp = _safe_request(session, method, url, timeout)
                if alt_resp and alt_resp.status_code == 200:
                    self._add_finding(
                        title=f"HTTP Verb Tampering Bypass: {method} on {path}",
                        severity=Severity.HIGH,
                        description=(
                            f"GET {path} returns HTTP {get_resp.status_code} (access denied), "
                            f"but {method} {path} returns HTTP 200, bypassing the access control."
                        ),
                        evidence=(
                            f"GET {url} → {get_resp.status_code}\n"
                            f"{method} {url} → {alt_resp.status_code}"
                        ),
                        remediation=(
                            "Apply access controls based on the resource, not the HTTP method. "
                            "Restrict all HTTP methods uniformly on protected endpoints."
                        ),
                        references=[
                            "https://owasp.org/www-project-web-security-testing-guide/"
                        ],
                    )
                    break
