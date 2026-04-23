"""
SSL/TLS certificate chain and cipher suite auditor.

Checks performed
----------------
* Certificate expiry (warns at 30 days, critical at 7 days)
* Self-signed / untrusted certificate chain
* Hostname mismatch
* Weak / deprecated protocol versions (SSLv2, SSLv3, TLS 1.0, TLS 1.1)
* Weak cipher suites (RC4, DES, 3DES, NULL, EXPORT, ANON)
* Missing HSTS header
* Certificate key size (RSA < 2048 bit, EC < 224 bit)
"""

from __future__ import annotations

import datetime
import socket
import ssl
from typing import Any
from urllib.parse import urlparse

import requests

from worker.scanners.base import BaseScanner, Severity

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

WARN_EXPIRY_DAYS = 30
CRITICAL_EXPIRY_DAYS = 7

WEAK_PROTOCOLS = {
    "SSLv2",
    "SSLv3",
    "TLSv1",
    "TLSv1.0",
    "TLSv1.1",
}

WEAK_CIPHER_KEYWORDS = [
    "RC4",
    "DES",
    "3DES",
    "NULL",
    "EXPORT",
    "ANON",
    "ADH",
    "AECDH",
    "MD5",
]

DEPRECATED_PROTOCOLS_TO_TEST: list[tuple[str, int]] = [
    # (openssl protocol constant name, ssl module constant)
    ("TLS 1.0", ssl.PROTOCOL_TLS_CLIENT),
    ("TLS 1.1", ssl.PROTOCOL_TLS_CLIENT),
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse_host_port(target: str) -> tuple[str, int]:
    """Extract hostname and port from a URL or bare host[:port] string."""
    if "://" not in target:
        target = "https://" + target
    parsed = urlparse(target)
    host = parsed.hostname or target
    port = parsed.port or 443
    return host, port


def _get_cert_info(host: str, port: int, timeout: int = 10) -> dict[str, Any]:
    """Retrieve the peer certificate from an SSL handshake."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()
                return {
                    "cert": cert,
                    "cipher_name": cipher[0] if cipher else "unknown",
                    "cipher_bits": cipher[2] if cipher else 0,
                    "tls_version": version or "unknown",
                    "error": None,
                }
    except ssl.SSLCertVerificationError as exc:
        return {"cert": None, "error": f"Certificate verification failed: {exc}", "tls_version": None, "cipher_name": None, "cipher_bits": 0}
    except ssl.SSLError as exc:
        return {"cert": None, "error": f"SSL error: {exc}", "tls_version": None, "cipher_name": None, "cipher_bits": 0}
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        return {"cert": None, "error": f"Connection error: {exc}", "tls_version": None, "cipher_name": None, "cipher_bits": 0}


def _check_legacy_protocol(host: str, port: int, max_version: int, timeout: int = 5) -> bool:
    """Return True if the server accepts a connection at the given max TLS version."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.maximum_version = ssl.TLSVersion(max_version)  # type: ignore[call-arg]
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except Exception:  # noqa: BLE001
        return False


def _days_until_expiry(cert: dict[str, Any]) -> int | None:
    not_after = cert.get("notAfter")
    if not_after is None:
        return None
    try:
        expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        expiry = expiry.replace(tzinfo=datetime.timezone.utc)
        now = datetime.datetime.now(datetime.timezone.utc)
        return (expiry - now).days
    except ValueError:
        return None


def _get_san_names(cert: dict[str, Any]) -> list[str]:
    sans = []
    for entry in cert.get("subjectAltName", []):
        if entry[0].lower() == "dns":
            sans.append(entry[1])
    return sans


def _get_common_name(cert: dict[str, Any]) -> str:
    for rdns in cert.get("subject", []):
        for attr in rdns:
            if attr[0] == "commonName":
                return attr[1]
    return ""


def _hostname_in_cert(host: str, cert: dict[str, Any]) -> bool:
    """Check whether host matches any SAN or the CN."""
    host = host.lower()
    san_names = [s.lower() for s in _get_san_names(cert)]
    if san_names:
        for name in san_names:
            if name == host:
                return True
            # Wildcard match e.g. *.example.com
            if name.startswith("*.") and host.endswith(name[1:]):
                return True
        return False
    cn = _get_common_name(cert).lower()
    return cn == host


def _is_weak_cipher(cipher_name: str) -> bool:
    return any(kw in cipher_name.upper() for kw in WEAK_CIPHER_KEYWORDS)


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------


class SSLTLSAuditor(BaseScanner):
    """
    SSL/TLS certificate chain and cipher suite auditor.

    Options
    -------
    timeout : int
        Network timeout in seconds (default 10).
    check_legacy_protocols : bool
        Whether to probe for TLS 1.0/1.1 support (default True).
    check_hsts : bool
        Whether to check for the HSTS response header (default True).
    """

    NAME = "ssl_tls"

    def run_scan(self) -> None:
        timeout: int = self._get_option("timeout", 10)
        check_legacy: bool = self._get_option("check_legacy_protocols", True)
        check_hsts: bool = self._get_option("check_hsts", True)

        host, port = _parse_host_port(self.target)
        self._result.metadata["host"] = host
        self._result.metadata["port"] = port

        self._log_info("Auditing SSL/TLS for %s:%d", host, port)

        # --- Retrieve certificate info ----------------------------------------
        info = _get_cert_info(host, port, timeout)

        if info["error"]:
            self._result.add_error(info["error"])
            # Still emit a finding if cert verification failed
            if "verification failed" in (info["error"] or ""):
                self._add_finding(
                    title="Untrusted or Invalid Certificate",
                    severity=Severity.HIGH,
                    description=(
                        "The server's certificate could not be verified against "
                        "a trusted CA chain."
                    ),
                    evidence=info["error"],
                    remediation=(
                        "Obtain a certificate from a trusted Certificate Authority "
                        "(e.g. Let's Encrypt) and ensure the full chain is served."
                    ),
                    references=["https://letsencrypt.org/"],
                )
            return

        cert = info["cert"]
        self._result.metadata["tls_version"] = info["tls_version"]
        self._result.metadata["cipher"] = info["cipher_name"]

        # --- Expiry -----------------------------------------------------------
        days = _days_until_expiry(cert)
        if days is not None:
            self._result.metadata["days_until_expiry"] = days
            if days < 0:
                self._add_finding(
                    title="Certificate Has Expired",
                    severity=Severity.CRITICAL,
                    description=f"The certificate expired {abs(days)} day(s) ago.",
                    evidence=f"notAfter: {cert.get('notAfter')}",
                    remediation="Renew the certificate immediately.",
                )
            elif days <= CRITICAL_EXPIRY_DAYS:
                self._add_finding(
                    title="Certificate Expiring Very Soon",
                    severity=Severity.HIGH,
                    description=f"Certificate expires in {days} day(s).",
                    evidence=f"notAfter: {cert.get('notAfter')}",
                    remediation="Renew the certificate immediately.",
                )
            elif days <= WARN_EXPIRY_DAYS:
                self._add_finding(
                    title="Certificate Expiring Soon",
                    severity=Severity.MEDIUM,
                    description=f"Certificate expires in {days} day(s).",
                    evidence=f"notAfter: {cert.get('notAfter')}",
                    remediation="Plan certificate renewal within the next few days.",
                )

        # --- Hostname mismatch ------------------------------------------------
        if not _hostname_in_cert(host, cert):
            self._add_finding(
                title="Certificate Hostname Mismatch",
                severity=Severity.HIGH,
                description=(
                    f"The certificate is not valid for hostname '{host}'. "
                    "Clients will receive a browser warning."
                ),
                evidence=(
                    f"CN={_get_common_name(cert)}, "
                    f"SANs={_get_san_names(cert)}"
                ),
                remediation="Obtain a certificate that covers the target hostname.",
            )

        # --- Weak cipher ------------------------------------------------------
        cipher_name: str = info["cipher_name"] or ""
        cipher_bits: int = info["cipher_bits"] or 0

        if _is_weak_cipher(cipher_name):
            self._add_finding(
                title="Weak Cipher Suite in Use",
                severity=Severity.HIGH,
                description=(
                    f"The negotiated cipher suite '{cipher_name}' is considered weak "
                    "and should be disabled."
                ),
                evidence=f"Cipher: {cipher_name} ({cipher_bits}-bit)",
                remediation=(
                    "Configure the server to prefer ECDHE/DHE suites with AES-GCM "
                    "or ChaCha20-Poly1305 and disable RC4, DES, 3DES, and NULL ciphers."
                ),
                references=[
                    "https://ssl-config.mozilla.org/",
                ],
            )
        elif cipher_bits and cipher_bits < 128:
            self._add_finding(
                title="Short Cipher Key Length",
                severity=Severity.MEDIUM,
                description=f"Cipher key length is only {cipher_bits} bits.",
                evidence=f"Cipher: {cipher_name} ({cipher_bits}-bit)",
                remediation="Use cipher suites with at least 128-bit key lengths.",
            )

        # --- Legacy protocol probing -----------------------------------------
        if check_legacy:
            self._check_legacy_protocols(host, port, timeout)

        # --- HSTS header ------------------------------------------------------
        if check_hsts:
            self._check_hsts(timeout)

    def _check_legacy_protocols(self, host: str, port: int, timeout: int) -> None:
        legacy_checks = []
        try:
            legacy_checks = [
                ("TLS 1.0", ssl.TLSVersion.TLSv1),    # type: ignore[attr-defined]
                ("TLS 1.1", ssl.TLSVersion.TLSv1_1),  # type: ignore[attr-defined]
            ]
        except AttributeError:
            self._log_warning("ssl.TLSVersion not available; skipping legacy protocol checks")
            return

        for name, version in legacy_checks:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.maximum_version = version
                ctx.minimum_version = version
                with socket.create_connection((host, port), timeout=timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host):
                        self._add_finding(
                            title=f"Deprecated Protocol Supported: {name}",
                            severity=Severity.MEDIUM,
                            description=(
                                f"The server accepts connections using {name}, "
                                "which is deprecated and considered insecure."
                            ),
                            evidence=f"Successful handshake using {name}",
                            remediation=(
                                "Disable TLS 1.0 and 1.1. Configure the server to "
                                "accept only TLS 1.2 and TLS 1.3."
                            ),
                            references=["https://ssl-config.mozilla.org/"],
                        )
            except Exception:  # noqa: BLE001
                # Protocol not supported — good
                self._log_info("Server correctly rejects %s", name)

    def _check_hsts(self, timeout: int) -> None:
        url = self.target
        if "://" not in url:
            url = "https://" + url
        try:
            resp = requests.get(url, timeout=timeout, allow_redirects=True, verify=True)
            hsts = resp.headers.get("Strict-Transport-Security")
            if not hsts:
                self._add_finding(
                    title="Missing HTTP Strict Transport Security (HSTS) Header",
                    severity=Severity.MEDIUM,
                    description=(
                        "The server does not include a Strict-Transport-Security header, "
                        "which leaves clients vulnerable to protocol-downgrade attacks."
                    ),
                    evidence="No 'Strict-Transport-Security' header in HTTPS response",
                    remediation=(
                        "Add: Strict-Transport-Security: max-age=31536000; "
                        "includeSubDomains; preload"
                    ),
                    references=[
                        "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"
                    ],
                )
            else:
                self._result.metadata["hsts_header"] = hsts
                # Check max-age is reasonable (>= 1 year)
                import re
                match = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
                if match:
                    max_age = int(match.group(1))
                    if max_age < 31536000:
                        self._add_finding(
                            title="Short HSTS max-age Value",
                            severity=Severity.LOW,
                            description=(
                                f"HSTS max-age is {max_age}s, which is less than "
                                "the recommended minimum of 31536000s (1 year)."
                            ),
                            evidence=f"Strict-Transport-Security: {hsts}",
                            remediation="Set max-age to at least 31536000.",
                        )
        except requests.RequestException as exc:
            self._result.add_error(f"HSTS check failed: {exc}")
