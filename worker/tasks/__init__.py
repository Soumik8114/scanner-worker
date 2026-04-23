"""
Tasks initialization.
"""
from worker.tasks.scan_dispatcher import (
    dispatch_scan,
    sqli_xss_scan,
    ssl_tls_scan,
    port_scan,
    file_upload_scan,
    auth_bypass_scan,
    misconfig_scan,
)

__all__ = [
    "dispatch_scan",
    "sqli_xss_scan",
    "ssl_tls_scan",
    "port_scan",
    "file_upload_scan",
    "auth_bypass_scan",
    "misconfig_scan",
]
