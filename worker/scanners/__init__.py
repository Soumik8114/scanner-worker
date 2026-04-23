"""
Scanners package — exports all scanner classes and shared types.
"""

from worker.scanners.base import (
    BaseScanner,
    Finding,
    ScanResult,
    ScanStatus,
    Severity,
)
from worker.scanners.file_upload.bypass_logic import FileUploadScanner
from worker.scanners.owasp_top_10.auth_bypass import AuthBypassScanner
from worker.scanners.owasp_top_10.misconfig import MisconfigScanner
from worker.scanners.port_scanner.nmap_runner import PortScanner
from worker.scanners.sqli_xss.engine import SQLiXSSScanner
from worker.scanners.ssl_tls.auditor import SSLTLSAuditor

__all__ = [
    # Base types
    "BaseScanner",
    "Finding",
    "ScanResult",
    "ScanStatus",
    "Severity",
    # Concrete scanners
    "SQLiXSSScanner",
    "SSLTLSAuditor",
    "PortScanner",
    "FileUploadScanner",
    "MisconfigScanner",
    "AuthBypassScanner",
]

# Registry maps scan_type strings (used by the dispatcher) to scanner classes
SCANNER_REGISTRY: dict[str, type[BaseScanner]] = {
    "sqli_xss": SQLiXSSScanner,
    "ssl_tls": SSLTLSAuditor,
    "port_scan": PortScanner,
    "file_upload": FileUploadScanner,
    "misconfig": MisconfigScanner,
    "auth_bypass": AuthBypassScanner,
}
