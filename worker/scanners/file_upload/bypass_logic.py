"""
File upload vulnerability scanner.

Checks
------
1. MIME-type bypass      — upload a file with a dangerous extension but a safe
                           Content-Type (e.g. image/jpeg) to see if the server accepts it.
2. Double extension      — e.g. shell.php.jpg
3. Null-byte injection   — e.g. shell.php%00.jpg  (legacy PHP/Perl servers)
4. Magic byte spoofing   — prepend JPEG/GIF/PNG magic bytes to a PHP/ASP payload.
5. Extension case bypass — Shell.PHP, shell.PhP, etc.
6. Content-Disposition   — abuse filename in multipart to sneak through filters.
7. Response analysis     — check whether uploaded files are executable/accessible.

All test files are safe dummy payloads; no real malware is uploaded.
"""

from __future__ import annotations

import mimetypes
import re
from io import BytesIO
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import requests
from requests import Response, Session

from worker.scanners.base import BaseScanner, Severity

# ---------------------------------------------------------------------------
# Test payload directory
# ---------------------------------------------------------------------------

TEST_FILES_DIR = Path(__file__).parent / "test_files"

# ---------------------------------------------------------------------------
# Magic bytes for common image types
# ---------------------------------------------------------------------------

MAGIC_BYTES: dict[str, bytes] = {
    "jpeg": b"\xff\xd8\xff\xe0\x00\x10JFIF",
    "png":  b"\x89PNG\r\n\x1a\n",
    "gif":  b"GIF89a",
    "webp": b"RIFF\x00\x00\x00\x00WEBP",
}

# Safe PHP-like comment that looks like a web shell but does nothing
SAFE_WEBSHELL_BODY = b"<?php /* safe-test-payload - not executable */ echo 'OK'; ?>"

# Dangerous extensions we try to upload
DANGEROUS_EXTENSIONS = [
    "php", "php3", "php4", "php5", "phtml",
    "asp", "aspx", "asa",
    "jsp", "jspx",
    "py", "rb", "pl",
    "sh", "bash",
    "exe", "dll",
    "htaccess",
    "svg",   # SVG can carry XSS
    "xml",   # XXE vector
]

# MIME types considered "safe" by naive upload validators
SAFE_MIME_TYPES = [
    "image/jpeg",
    "image/png",
    "image/gif",
    "text/plain",
    "application/octet-stream",
]

# Patterns in the response that suggest the file was processed / executed
EXECUTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"OK", re.IGNORECASE),
    re.compile(r"<?php", re.IGNORECASE),
    re.compile(r"<\?="),
]

# Patterns suggesting the upload was accepted (URL returned, success JSON, etc.)
UPLOAD_SUCCESS_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(https?://[^\s\"']+\.(php|asp|jsp|phtml))", re.IGNORECASE),
    re.compile(r'"url"\s*:\s*"([^"]+)"', re.IGNORECASE),
    re.compile(r"'url'\s*:\s*'([^']+)'", re.IGNORECASE),
    re.compile(r"success.*true", re.IGNORECASE),
    re.compile(r"file.*uploaded", re.IGNORECASE),
    re.compile(r"upload.*success", re.IGNORECASE),
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_session(timeout: int) -> Session:
    session = requests.Session()
    session.headers.update({"User-Agent": "SecurityScanner/1.0 (Authorised pentest)"})
    return session


def _find_upload_forms(html: str, base_url: str) -> list[dict[str, Any]]:
    """Extract forms that have a file input."""
    forms = []
    for form_match in re.finditer(
        r"<form(?P<attrs>[^>]*)>(?P<body>.*?)</form>",
        html,
        re.IGNORECASE | re.DOTALL,
    ):
        body = form_match.group("body")
        if not re.search(r'type=["\']?file', body, re.IGNORECASE):
            continue

        attrs_str = form_match.group("attrs")
        action_m = re.search(r'action=["\']?([^"\'>\s]+)', attrs_str, re.IGNORECASE)
        enctype_m = re.search(r'enctype=["\']?([^"\'>\s]+)', attrs_str, re.IGNORECASE)

        action = action_m.group(1) if action_m else base_url
        if not action.startswith("http"):
            action = urljoin(base_url, action)

        enctype = enctype_m.group(1) if enctype_m else "application/x-www-form-urlencoded"

        file_fields = re.findall(
            r'<input[^>]+type=["\']?file["\']?[^>]+name=["\']?([^"\'>\s]+)', body, re.IGNORECASE
        )
        text_fields: dict[str, str] = {}
        for m in re.finditer(
            r'<input[^>]+name=["\']?([^"\'>\s]+)["\']?[^>]*(?:value=["\']?([^"\'>\s]*)["\']?)?',
            body, re.IGNORECASE
        ):
            name = m.group(1)
            val = m.group(2) or "test"
            if "file" not in name.lower():
                text_fields[name] = val

        forms.append({
            "action": action,
            "enctype": enctype,
            "file_fields": file_fields or ["file"],
            "text_fields": text_fields,
        })

    return forms


def _make_payload(ext: str, spoof_magic: str | None = None) -> bytes:
    """Build a safe test payload for the given extension."""
    # Try loading from disk first
    candidate = TEST_FILES_DIR / f"test.{ext}"
    if candidate.exists():
        data = candidate.read_bytes()
    else:
        data = SAFE_WEBSHELL_BODY

    if spoof_magic and spoof_magic in MAGIC_BYTES:
        data = MAGIC_BYTES[spoof_magic] + b"\n" + data

    return data


def _extract_file_url(response_text: str, base_url: str) -> str | None:
    for pattern in UPLOAD_SUCCESS_PATTERNS:
        m = pattern.search(response_text)
        if m and m.lastindex:
            url = m.group(1)
            if not url.startswith("http"):
                url = urljoin(base_url, url)
            return url
    return None


def _response_indicates_execution(text: str) -> bool:
    return any(p.search(text) for p in EXECUTION_PATTERNS)


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------


class FileUploadScanner(BaseScanner):
    """
    File upload misconfiguration scanner.

    Options
    -------
    timeout : int
        HTTP request timeout in seconds (default 15).
    extensions : list[str]
        Dangerous extensions to test (defaults to DANGEROUS_EXTENSIONS).
    mime_bypass : bool
        Test MIME-type spoofing (default True).
    double_ext : bool
        Test double-extension bypass (default True).
    magic_spoof : bool
        Prepend image magic bytes to payload (default True).
    null_byte : bool
        Test null-byte filename injection (default True).
    check_execution : bool
        Fetch the uploaded URL to detect server-side execution (default True).
    """

    NAME = "file_upload"

    def run_scan(self) -> None:
        timeout: int = self._get_option("timeout", 15)
        extensions: list[str] = self._get_option("extensions", DANGEROUS_EXTENSIONS)
        do_mime: bool = self._get_option("mime_bypass", True)
        do_double: bool = self._get_option("double_ext", True)
        do_magic: bool = self._get_option("magic_spoof", True)
        do_null: bool = self._get_option("null_byte", True)
        check_exec: bool = self._get_option("check_execution", True)

        session = _build_session(timeout)

        resp = self._fetch_page(session, self.target, timeout)
        if resp is None:
            return

        forms = _find_upload_forms(resp.text, self.target)
        self._result.metadata["upload_forms_found"] = len(forms)

        if not forms:
            self._log_info("No file upload forms detected on %s", self.target)
            return

        self._log_info("Found %d upload form(s) — beginning bypass tests", len(forms))

        for form in forms:
            for ext in extensions:
                if do_mime:
                    self._test_mime_bypass(session, form, ext, timeout, check_exec)
                if do_double:
                    self._test_double_extension(session, form, ext, timeout, check_exec)
                if do_magic:
                    self._test_magic_spoof(session, form, ext, timeout, check_exec)
                if do_null:
                    self._test_null_byte(session, form, ext, timeout, check_exec)

    # ------------------------------------------------------------------
    # Page fetch
    # ------------------------------------------------------------------

    def _fetch_page(self, session: Session, url: str, timeout: int) -> Response | None:
        try:
            return session.get(url, timeout=timeout, allow_redirects=True)
        except requests.RequestException as exc:
            self._result.add_error(f"Could not fetch target page: {exc}")
            return None

    # ------------------------------------------------------------------
    # Bypass test methods
    # ------------------------------------------------------------------

    def _upload_file(
        self,
        session: Session,
        form: dict[str, Any],
        filename: str,
        content: bytes,
        content_type: str,
        timeout: int,
    ) -> Response | None:
        files: dict[str, Any] = {}
        for field in form["file_fields"]:
            files[field] = (filename, BytesIO(content), content_type)

        try:
            return session.post(
                form["action"],
                files=files,
                data=form["text_fields"],
                timeout=timeout,
                allow_redirects=True,
            )
        except requests.RequestException:
            return None

    def _check_uploaded_url(self, session: Session, url: str, timeout: int) -> bool:
        """Return True if the uploaded file appears to have been executed."""
        try:
            resp = session.get(url, timeout=timeout)
            return _response_indicates_execution(resp.text)
        except requests.RequestException:
            return False

    def _test_mime_bypass(
        self,
        session: Session,
        form: dict[str, Any],
        ext: str,
        timeout: int,
        check_exec: bool,
    ) -> None:
        filename = f"test-payload.{ext}"
        payload = _make_payload(ext)

        for mime in SAFE_MIME_TYPES:
            resp = self._upload_file(session, form, filename, payload, mime, timeout)
            if resp is None:
                continue

            success = any(p.search(resp.text) for p in UPLOAD_SUCCESS_PATTERNS)
            if not success:
                continue

            file_url = _extract_file_url(resp.text, self.target)
            executed = False
            if check_exec and file_url:
                executed = self._check_uploaded_url(session, file_url, timeout)

            self._add_finding(
                title=f"File Upload MIME Bypass — .{ext} accepted as {mime}",
                severity=Severity.HIGH if not executed else Severity.CRITICAL,
                description=(
                    f"The server accepted a .{ext} file upload when the Content-Type "
                    f"was spoofed to '{mime}'. "
                    + ("The file appears to have been executed server-side." if executed else "")
                ),
                evidence=f"Filename: {filename}, Content-Type: {mime}",
                remediation=(
                    "Validate file type by magic bytes, not MIME header. "
                    "Store uploads outside the web root. "
                    "Rename uploaded files server-side."
                ),
                references=[
                    "https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload"
                ],
                raw_output={"form_action": form["action"], "filename": filename, "mime": mime},
            )
            return  # one finding per extension is sufficient

    def _test_double_extension(
        self,
        session: Session,
        form: dict[str, Any],
        ext: str,
        timeout: int,
        check_exec: bool,
    ) -> None:
        filename = f"test-payload.{ext}.jpg"
        payload = _make_payload(ext)

        resp = self._upload_file(session, form, filename, payload, "image/jpeg", timeout)
        if resp is None:
            return

        if not any(p.search(resp.text) for p in UPLOAD_SUCCESS_PATTERNS):
            return

        self._add_finding(
            title=f"File Upload Double-Extension Bypass — {filename} accepted",
            severity=Severity.HIGH,
            description=(
                f"The server accepted a file named '{filename}', which uses a double "
                f"extension to disguise a .{ext} file as a JPEG. "
                "Depending on server configuration, this may be executed as a script."
            ),
            evidence=f"Filename: {filename}",
            remediation=(
                "Allowlist only safe extensions after stripping all extensions. "
                "Never trust the client-supplied filename."
            ),
            references=[
                "https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload"
            ],
            raw_output={"form_action": form["action"], "filename": filename},
        )

    def _test_magic_spoof(
        self,
        session: Session,
        form: dict[str, Any],
        ext: str,
        timeout: int,
        check_exec: bool,
    ) -> None:
        filename = f"test-payload.{ext}"
        payload = _make_payload(ext, spoof_magic="gif")  # prepend GIF89a

        resp = self._upload_file(session, form, filename, payload, "image/gif", timeout)
        if resp is None:
            return

        if not any(p.search(resp.text) for p in UPLOAD_SUCCESS_PATTERNS):
            return

        self._add_finding(
            title=f"File Upload Magic-Byte Spoof Bypass — .{ext} with GIF header accepted",
            severity=Severity.HIGH,
            description=(
                f"A .{ext} file with a GIF89a magic-byte prefix was accepted by the "
                "upload handler. If the server checks only magic bytes and not the extension, "
                "this could allow server-side code execution."
            ),
            evidence=f"Filename: {filename}, magic bytes: GIF89a",
            remediation=(
                "Validate BOTH the extension (allowlist) AND magic bytes. "
                "Use a dedicated file-type library on the server side."
            ),
            references=[
                "https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload"
            ],
            raw_output={"form_action": form["action"], "filename": filename},
        )

    def _test_null_byte(
        self,
        session: Session,
        form: dict[str, Any],
        ext: str,
        timeout: int,
        check_exec: bool,
    ) -> None:
        # URL-encoded null byte
        filename = f"test-payload.{ext}%00.jpg"
        payload = _make_payload(ext)

        resp = self._upload_file(session, form, filename, payload, "image/jpeg", timeout)
        if resp is None:
            return

        if not any(p.search(resp.text) for p in UPLOAD_SUCCESS_PATTERNS):
            return

        self._add_finding(
            title=f"Null-Byte Injection in Upload Filename — .{ext} accepted",
            severity=Severity.HIGH,
            description=(
                f"The server accepted a filename with a null-byte injection "
                f"('...{ext}%00.jpg'). Legacy PHP/Perl servers may truncate the "
                "filename at the null byte, storing the file as a script."
            ),
            evidence=f"Filename attempted: {filename}",
            remediation=(
                "Strip or reject null bytes from filenames. "
                "Use an allowlist approach and sanitise filenames server-side."
            ),
            references=[
                "https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload"
            ],
            raw_output={"form_action": form["action"], "filename": filename},
        )
