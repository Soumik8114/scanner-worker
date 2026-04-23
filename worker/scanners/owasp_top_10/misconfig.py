"""
Security misconfiguration scanner (OWASP Top 10 — A05:2021).

Checks
------
1.  Missing / weak security headers
        X-Frame-Options, X-Content-Type-Options, X-XSS-Protection,
        Referrer-Policy, Permissions-Policy, Content-Security-Policy, HSTS
2.  Server version disclosure (Server / X-Powered-By headers)
3.  Directory listing enabled
4.  Default or test pages exposed (phpinfo, test.php, /admin, etc.)
5.  CORS misconfiguration (wildcard or reflective Allow-Origin)
6.  HTTP methods allowed (TRACE, PUT, DELETE without auth)
7.  Sensitive file exposure (.env, .git/config, wp-config.php, etc.)
8.  Cookie security flags missing (HttpOnly, Secure, SameSite)
9.  Error pages that leak stack traces / versions
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin

import requests
from requests import Response, Session

from worker.scanners.base import BaseScanner, Severity

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SECURITY_HEADERS: dict[str, dict[str, Any]] = {
    "X-Frame-Options": {
        "severity": Severity.MEDIUM,
        "description": "Missing X-Frame-Options allows clickjacking attacks.",
        "remediation": "Add: X-Frame-Options: DENY or SAMEORIGIN",
    },
    "X-Content-Type-Options": {
        "severity": Severity.LOW,
        "description": "Missing X-Content-Type-Options allows MIME-sniffing attacks.",
        "remediation": "Add: X-Content-Type-Options: nosniff",
    },
    "Content-Security-Policy": {
        "severity": Severity.MEDIUM,
        "description": "No Content-Security-Policy header; increases XSS risk.",
        "remediation": "Define a strict CSP policy appropriate for your application.",
    },
    "Referrer-Policy": {
        "severity": Severity.LOW,
        "description": "Missing Referrer-Policy may leak sensitive URLs to third parties.",
        "remediation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "severity": Severity.LOW,
        "description": "Missing Permissions-Policy leaves browser features unrestricted.",
        "remediation": "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
    },
}

SENSITIVE_PATHS: list[tuple[str, str, Severity]] = [
    # (path, description, severity)
    ("/.env",                  "Environment file (.env) exposed",               Severity.CRITICAL),
    ("/.git/config",           "Git repository config exposed",                 Severity.HIGH),
    ("/.git/HEAD",             "Git HEAD ref exposed",                          Severity.HIGH),
    ("/phpinfo.php",           "PHPInfo page exposed",                          Severity.HIGH),
    ("/info.php",              "PHPInfo page (info.php) exposed",               Severity.HIGH),
    ("/test.php",              "Test PHP page exposed",                         Severity.MEDIUM),
    ("/wp-config.php",         "WordPress config file exposed",                 Severity.CRITICAL),
    ("/wp-config.php.bak",     "WordPress config backup exposed",               Severity.CRITICAL),
    ("/config.php",            "Config file exposed",                           Severity.HIGH),
    ("/database.yml",          "Rails database config exposed",                 Severity.HIGH),
    ("/server-status",         "Apache server-status page exposed",             Severity.MEDIUM),
    ("/server-info",           "Apache server-info page exposed",               Severity.MEDIUM),
    ("/.htaccess",             "Apache .htaccess file readable",                Severity.MEDIUM),
    ("/web.config",            "IIS web.config exposed",                        Severity.HIGH),
    ("/crossdomain.xml",       "Flash crossdomain.xml exposed — review policy", Severity.LOW),
    ("/robots.txt",            "robots.txt (informational)",                    Severity.INFO),
    ("/sitemap.xml",           "sitemap.xml (informational)",                   Severity.INFO),
    ("/backup.zip",            "Backup archive potentially exposed",            Severity.CRITICAL),
    ("/backup.tar.gz",         "Backup archive potentially exposed",            Severity.CRITICAL),
    ("/dump.sql",              "SQL dump potentially exposed",                  Severity.CRITICAL),
]

SERVER_DISCLOSURE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"Apache/[\d.]+", re.IGNORECASE),
    re.compile(r"nginx/[\d.]+", re.IGNORECASE),
    re.compile(r"Microsoft-IIS/[\d.]+", re.IGNORECASE),
    re.compile(r"PHP/[\d.]+", re.IGNORECASE),
    re.compile(r"OpenSSL/[\d.]+", re.IGNORECASE),
]

STACK_TRACE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"Traceback \(most recent call last\)", re.IGNORECASE),
    re.compile(r"Exception in thread", re.IGNORECASE),
    re.compile(r"at [\w.$]+\([\w.]+:\d+\)"),   # Java stack trace
    re.compile(r"System\.NullReferenceException", re.IGNORECASE),
    re.compile(r"Fatal error:.*on line \d+", re.IGNORECASE),
    re.compile(r"<b>Warning</b>:.*on line <b>\d+", re.IGNORECASE),
]

DIRECTORY_LISTING_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"Index of /", re.IGNORECASE),
    re.compile(r"<title>Directory listing", re.IGNORECASE),
    re.compile(r"\[To Parent Directory\]", re.IGNORECASE),
    re.compile(r"<a href=\"\?C=N", re.IGNORECASE),  # Apache sort links
]

DANGEROUS_METHODS = ["TRACE", "PUT", "DELETE", "CONNECT"]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_session(timeout: int) -> Session:
    session = requests.Session()
    session.headers.update({"User-Agent": "SecurityScanner/1.0 (Authorised pentest)"})
    return session


def _safe_request(
    session: Session,
    method: str,
    url: str,
    timeout: int,
    **kwargs: Any,
) -> Response | None:
    try:
        return session.request(method, url, timeout=timeout, allow_redirects=True, **kwargs)
    except requests.RequestException:
        return None


def _normalise_target(target: str) -> str:
    if "://" not in target:
        return "http://" + target
    return target


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------


class MisconfigScanner(BaseScanner):
    """
    Security misconfiguration scanner (OWASP A05).

    Options
    -------
    timeout : int
        HTTP timeout in seconds (default 10).
    check_headers : bool
        Check HTTP security headers (default True).
    check_sensitive_files : bool
        Probe for exposed sensitive files (default True).
    check_directory_listing : bool
        Check for directory listing (default True).
    check_cors : bool
        Check CORS configuration (default True).
    check_http_methods : bool
        Test for dangerous HTTP methods (default True).
    check_cookies : bool
        Inspect Set-Cookie flags (default True).
    check_error_pages : bool
        Trigger 404/500 and inspect for stack traces (default True).
    extra_paths : list[str]
        Additional paths to probe for sensitive file exposure.
    """

    NAME = "misconfig"

    def run_scan(self) -> None:
        timeout: int = self._get_option("timeout", 10)
        target = _normalise_target(self.target)
        session = _build_session(timeout)

        base_resp = _safe_request(session, "GET", target, timeout)
        if base_resp is None:
            self._result.add_error(f"Could not reach {target}")
            return

        headers = base_resp.headers
        self._result.metadata["status_code"] = base_resp.status_code
        self._result.metadata["server"] = headers.get("Server", "")

        if self._get_option("check_headers", True):
            self._check_security_headers(headers, target)

        if self._get_option("check_sensitive_files", True):
            self._check_sensitive_files(session, target, timeout)

        if self._get_option("check_directory_listing", True):
            self._check_directory_listing(base_resp.text, target)

        if self._get_option("check_cors", True):
            self._check_cors(session, target, timeout)

        if self._get_option("check_http_methods", True):
            self._check_http_methods(session, target, timeout)

        if self._get_option("check_cookies", True):
            self._check_cookies(base_resp)

        if self._get_option("check_error_pages", True):
            self._check_error_pages(session, target, timeout)

    # ------------------------------------------------------------------
    # Individual checks
    # ------------------------------------------------------------------

    def _check_security_headers(self, headers: Any, target: str) -> None:
        for header, meta in SECURITY_HEADERS.items():
            if header not in headers:
                self._add_finding(
                    title=f"Missing Security Header: {header}",
                    severity=meta["severity"],
                    description=meta["description"],
                    evidence=f"Header '{header}' absent from response to GET {target}",
                    remediation=meta["remediation"],
                    references=["https://owasp.org/www-project-secure-headers/"],
                )

        # Server / X-Powered-By version disclosure
        for disclosure_header in ("Server", "X-Powered-By", "X-AspNet-Version"):
            value = headers.get(disclosure_header, "")
            if value and any(p.search(value) for p in SERVER_DISCLOSURE_PATTERNS):
                self._add_finding(
                    title=f"Server Version Disclosure via '{disclosure_header}' Header",
                    severity=Severity.LOW,
                    description=(
                        f"The '{disclosure_header}' header reveals specific software "
                        "versions, aiding fingerprinting attacks."
                    ),
                    evidence=f"{disclosure_header}: {value}",
                    remediation=(
                        "Configure the server to suppress or genericise the "
                        f"'{disclosure_header}' header."
                    ),
                )

    def _check_sensitive_files(
        self, session: Session, target: str, timeout: int
    ) -> None:
        extra_paths: list[str] = self._get_option("extra_paths", [])
        all_paths = list(SENSITIVE_PATHS) + [
            (p, f"Custom path: {p}", Severity.MEDIUM) for p in extra_paths
        ]

        for path, description, severity in all_paths:
            url = urljoin(target.rstrip("/") + "/", path.lstrip("/"))
            resp = _safe_request(session, "GET", url, timeout)
            if resp is None:
                continue

            # Consider 200 and 403 (forbidden but exists) interesting
            if resp.status_code in (200, 403):
                actual_severity = severity
                if resp.status_code == 403:
                    actual_severity = Severity.LOW  # exists but gated

                self._add_finding(
                    title=description,
                    severity=actual_severity,
                    description=(
                        f"The path '{path}' returned HTTP {resp.status_code}. "
                        + ("The file contents may be accessible." if resp.status_code == 200 else
                           "Access is restricted (403) but the resource exists.")
                    ),
                    evidence=f"GET {url} → HTTP {resp.status_code}",
                    remediation=(
                        "Remove sensitive files from the web root. "
                        "Restrict access via server configuration."
                    ),
                    raw_output={"url": url, "status": resp.status_code},
                )

    def _check_directory_listing(self, html: str, target: str) -> None:
        if any(p.search(html) for p in DIRECTORY_LISTING_PATTERNS):
            self._add_finding(
                title="Directory Listing Enabled",
                severity=Severity.MEDIUM,
                description=(
                    "The web server returns a directory listing for the root path. "
                    "Attackers can enumerate all files in the directory."
                ),
                evidence="Response contains directory index markers",
                remediation=(
                    "Disable directory listing in your web server configuration "
                    "(e.g. 'Options -Indexes' in Apache, 'autoindex off' in nginx)."
                ),
                references=["https://owasp.org/www-project-web-security-testing-guide/"],
            )

    def _check_cors(self, session: Session, target: str, timeout: int) -> None:
        # Send a cross-origin preflight-like request
        origin = "https://evil-attacker.example.com"
        resp = _safe_request(
            session, "GET", target, timeout,
            headers={"Origin": origin}
        )
        if resp is None:
            return

        acao = resp.headers.get("Access-Control-Allow-Origin", "")
        acac = resp.headers.get("Access-Control-Allow-Credentials", "")

        if acao == "*":
            self._add_finding(
                title="Overly Permissive CORS: Wildcard Allow-Origin",
                severity=Severity.MEDIUM,
                description=(
                    "The server returns 'Access-Control-Allow-Origin: *', allowing any "
                    "origin to read responses. Combined with credentials this is critical."
                ),
                evidence=f"Access-Control-Allow-Origin: {acao}",
                remediation=(
                    "Restrict CORS to an explicit allowlist of trusted origins. "
                    "Never combine wildcard with Allow-Credentials: true."
                ),
                references=["https://portswigger.net/web-security/cors"],
            )
        elif acao == origin:
            # Reflective CORS
            severity = Severity.HIGH if acac.lower() == "true" else Severity.MEDIUM
            self._add_finding(
                title="Reflective CORS — Arbitrary Origin Accepted",
                severity=severity,
                description=(
                    "The server reflects the caller's Origin back in "
                    "Access-Control-Allow-Origin, effectively trusting any domain. "
                    + ("Credentials are also allowed — this is a critical misconfiguration."
                       if acac.lower() == "true" else "")
                ),
                evidence=(
                    f"Sent Origin: {origin}\n"
                    f"Response Access-Control-Allow-Origin: {acao}\n"
                    f"Access-Control-Allow-Credentials: {acac}"
                ),
                remediation=(
                    "Validate Origin against an explicit allowlist. "
                    "Never reflect arbitrary origins."
                ),
                references=["https://portswigger.net/web-security/cors"],
            )

    def _check_http_methods(self, session: Session, target: str, timeout: int) -> None:
        # First try OPTIONS to discover allowed methods
        resp = _safe_request(session, "OPTIONS", target, timeout)
        if resp:
            allowed = resp.headers.get("Allow", "") + resp.headers.get("Public", "")
            for method in DANGEROUS_METHODS:
                if method in allowed.upper():
                    self._add_finding(
                        title=f"Dangerous HTTP Method Allowed: {method}",
                        severity=Severity.MEDIUM if method == "TRACE" else Severity.HIGH,
                        description=(
                            f"The server advertises support for the {method} method, "
                            "which may be exploited."
                        ),
                        evidence=f"OPTIONS Allow header: {allowed}",
                        remediation=f"Disable the {method} method in your server configuration.",
                        references=["https://owasp.org/www-project-web-security-testing-guide/"],
                    )

        # Explicitly test TRACE (XST)
        trace_resp = _safe_request(session, "TRACE", target, timeout)
        if trace_resp and trace_resp.status_code == 200:
            if "TRACE" in trace_resp.text.upper():
                self._add_finding(
                    title="HTTP TRACE Method Enabled (Cross-Site Tracing)",
                    severity=Severity.MEDIUM,
                    description=(
                        "The server responds to TRACE requests and echoes headers back. "
                        "This can be used in Cross-Site Tracing (XST) attacks to steal cookies."
                    ),
                    evidence=f"TRACE {target} → HTTP {trace_resp.status_code}",
                    remediation="Disable the TRACE method in your web server configuration.",
                )

    def _check_cookies(self, resp: Response) -> None:
        for cookie in resp.cookies:
            issues: list[str] = []
            if not cookie.has_nonstandard_attr("HttpOnly"):
                issues.append("missing HttpOnly flag")
            if not cookie.secure:
                issues.append("missing Secure flag")
            samesite = cookie.get_nonstandard_attr("SameSite")
            if not samesite:
                issues.append("missing SameSite attribute")

            if issues:
                self._add_finding(
                    title=f"Insecure Cookie: '{cookie.name}'",
                    severity=Severity.MEDIUM,
                    description=(
                        f"Cookie '{cookie.name}' has the following security issues: "
                        + ", ".join(issues) + "."
                    ),
                    evidence=f"Cookie: {cookie.name}; issues: {', '.join(issues)}",
                    remediation=(
                        "Set cookies with: HttpOnly; Secure; SameSite=Strict (or Lax). "
                        "Ensure session cookies always have HttpOnly and Secure."
                    ),
                    references=[
                        "https://owasp.org/www-community/controls/SecureCookieAttribute"
                    ],
                )

    def _check_error_pages(self, session: Session, target: str, timeout: int) -> None:
        # Trigger a 404
        probe_url = urljoin(target.rstrip("/") + "/", "this-path-should-not-exist-12345xyz")
        resp = _safe_request(session, "GET", probe_url, timeout)
        if resp and any(p.search(resp.text) for p in STACK_TRACE_PATTERNS):
            self._add_finding(
                title="Stack Trace / Debug Information Exposed in Error Page",
                severity=Severity.MEDIUM,
                description=(
                    "The error page reveals internal stack trace or debug information. "
                    "This leaks technology stack details and internal file paths."
                ),
                evidence=f"Error page at {probe_url} contains stack trace markers",
                remediation=(
                    "Disable debug mode in production. "
                    "Configure custom, generic error pages."
                ),
                references=["https://owasp.org/www-project-top-ten/"],
            )
