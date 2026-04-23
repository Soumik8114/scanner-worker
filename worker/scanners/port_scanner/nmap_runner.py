"""
Port scanner — wraps python-nmap to perform host/service discovery.

Scan modes
----------
quick   : Top-100 ports, version detection disabled  (fast, low noise)
standard: Top-1000 ports, service/version detection  (default)
full    : All 65535 ports, service/version detection  (slow)
custom  : Uses caller-supplied `ports` option string  (e.g. "22,80,443,8080-8090")

Findings are emitted for:
* Dangerous services exposed on non-standard ports (telnet, ftp, rsh, etc.)
* Services running on ports commonly targeted by attackers
* Any open port if `report_all_open` option is True
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any
from urllib.parse import urlparse

try:
    import nmap  # python-nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False

from worker.scanners.base import BaseScanner, Severity

# ---------------------------------------------------------------------------
# Risk classification
# ---------------------------------------------------------------------------

# Services that are inherently dangerous / deprecated
DANGEROUS_SERVICES: dict[int, dict[str, Any]] = {
    21:  {"name": "FTP",    "severity": Severity.HIGH,   "reason": "Unencrypted file transfer; credentials sent in plaintext."},
    23:  {"name": "Telnet", "severity": Severity.CRITICAL,"reason": "Unencrypted remote shell; all data including passwords exposed."},
    25:  {"name": "SMTP (open relay)", "severity": Severity.MEDIUM, "reason": "May be used for spam relay if unauthenticated."},
    53:  {"name": "DNS",    "severity": Severity.LOW,    "reason": "DNS exposed externally; check for zone transfer vulnerability."},
    69:  {"name": "TFTP",   "severity": Severity.HIGH,   "reason": "TFTP has no authentication; allows arbitrary file read/write."},
    111: {"name": "RPC portmapper", "severity": Severity.HIGH, "reason": "Exposes RPC service list; commonly exploited."},
    135: {"name": "MS-RPC", "severity": Severity.HIGH,   "reason": "Windows RPC endpoint mapper; common attack vector."},
    137: {"name": "NetBIOS","severity": Severity.HIGH,   "reason": "NetBIOS name service; leaks hostnames and workgroup info."},
    139: {"name": "NetBIOS Session", "severity": Severity.HIGH, "reason": "SMB over NetBIOS; historical exploit target."},
    445: {"name": "SMB",    "severity": Severity.HIGH,   "reason": "SMB exposed externally; EternalBlue/WannaCry target."},
    512: {"name": "rexec",  "severity": Severity.CRITICAL,"reason": "Remote exec with minimal auth; legacy, insecure."},
    513: {"name": "rlogin", "severity": Severity.CRITICAL,"reason": "Remote login without encryption."},
    514: {"name": "rsh",    "severity": Severity.CRITICAL,"reason": "Remote shell with no encryption or strong auth."},
    1433: {"name": "MSSQL", "severity": Severity.HIGH,   "reason": "Database port exposed externally."},
    1521: {"name": "Oracle DB", "severity": Severity.HIGH, "reason": "Database port exposed externally."},
    2049: {"name": "NFS",   "severity": Severity.HIGH,   "reason": "NFS exposed externally; may allow unauthorised mount."},
    3306: {"name": "MySQL", "severity": Severity.HIGH,   "reason": "Database port exposed externally."},
    3389: {"name": "RDP",   "severity": Severity.HIGH,   "reason": "RDP exposed; target for brute-force and BlueKeep-style exploits."},
    5432: {"name": "PostgreSQL", "severity": Severity.HIGH, "reason": "Database port exposed externally."},
    5900: {"name": "VNC",   "severity": Severity.HIGH,   "reason": "VNC exposed; often weakly authenticated."},
    6379: {"name": "Redis", "severity": Severity.HIGH,   "reason": "Redis exposed without authentication by default."},
    27017: {"name": "MongoDB", "severity": Severity.HIGH,"reason": "MongoDB exposed; historically deployed without auth."},
}


def _resolve_host(target: str) -> str:
    """Extract/resolve hostname from a URL or bare host."""
    if "://" in target:
        host = urlparse(target).hostname or target
    else:
        host = target.split(":")[0]

    # Validate — raises ValueError for invalid, returns str for IP
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return host


def _nmap_args(mode: str, custom_ports: str | None) -> tuple[str, str]:
    """Return (ports_arg, nmap_flags) for the given scan mode."""
    if mode == "quick":
        return "--top-ports 100", "-sV --version-intensity 0 -T4"
    if mode == "full":
        return "1-65535", "-sV -T4"
    if mode == "custom" and custom_ports:
        return custom_ports, "-sV -T4"
    # default: standard
    return "--top-ports 1000", "-sV -T4"


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------


class PortScanner(BaseScanner):
    """
    Nmap-based port and service scanner.

    Options
    -------
    mode : str
        Scan mode: 'quick' | 'standard' | 'full' | 'custom' (default 'standard').
    ports : str
        Port range for 'custom' mode, e.g. "22,80,443,8080-9000".
    timeout : int
        Per-host timeout for nmap in seconds (default 300).
    report_all_open : bool
        Create an INFO finding for every open port (default False).
    sudo : bool
        Run nmap with sudo for SYN scans (default False).
    """

    NAME = "port_scanner"

    def run_scan(self) -> None:
        if not NMAP_AVAILABLE:
            self._result.add_error(
                "python-nmap is not installed. Install with: pip install python-nmap"
            )
            return

        mode: str = self._get_option("mode", "standard")
        custom_ports: str | None = self._get_option("ports", None)
        timeout: int = self._get_option("timeout", 300)
        report_all: bool = self._get_option("report_all_open", False)
        use_sudo: bool = self._get_option("sudo", False)

        host = _resolve_host(self.target)
        self._result.metadata["resolved_host"] = host
        self._result.metadata["scan_mode"] = mode

        ports_arg, flags = _nmap_args(mode, custom_ports)
        flags += f" --host-timeout {timeout}s"

        self._log_info("Running nmap: host=%s ports=%s flags=%s", host, ports_arg, flags)

        nm = nmap.PortScanner()

        try:
            if ports_arg.startswith("--"):
                # nmap extra args (e.g. --top-ports 100)
                nm.scan(hosts=host, arguments=f"{ports_arg} {flags}", sudo=use_sudo)
            else:
                nm.scan(hosts=host, ports=ports_arg, arguments=flags, sudo=use_sudo)
        except nmap.PortScannerError as exc:
            self._result.add_error(f"nmap execution error: {exc}")
            return
        except Exception as exc:  # noqa: BLE001
            self._result.add_error(f"Unexpected error during nmap scan: {exc}")
            return

        if host not in nm.all_hosts():
            self._result.add_error(f"Host {host} not found in nmap results — may be down or firewalled")
            return

        host_data = nm[host]
        self._result.metadata["nmap_state"] = host_data.state()
        self._result.metadata["nmap_command"] = nm.command_line()

        open_ports: list[dict[str, Any]] = []

        for proto in host_data.all_protocols():
            port_list = sorted(host_data[proto].keys())
            for port in port_list:
                port_info = host_data[proto][port]
                state = port_info.get("state", "unknown")

                if state != "open":
                    continue

                service = port_info.get("name", "unknown")
                product = port_info.get("product", "")
                version = port_info.get("version", "")
                extra = port_info.get("extrainfo", "")

                service_label = " ".join(filter(None, [product, version, extra])) or service

                open_ports.append({
                    "port": port,
                    "protocol": proto,
                    "service": service,
                    "product": service_label,
                    "state": state,
                })

                # Dangerous service check
                if port in DANGEROUS_SERVICES:
                    meta = DANGEROUS_SERVICES[port]
                    self._add_finding(
                        title=f"Dangerous Service Exposed: {meta['name']} (port {port}/{proto})",
                        severity=meta["severity"],
                        description=(
                            f"Port {port}/{proto} ({meta['name']}) is open on {host}. "
                            f"{meta['reason']}"
                        ),
                        evidence=f"Detected service: {service_label}",
                        remediation=(
                            "Firewall this port from external access. "
                            "Replace the service with an encrypted alternative where possible."
                        ),
                        raw_output=port_info,
                    )
                elif report_all:
                    self._add_finding(
                        title=f"Open Port: {port}/{proto} ({service})",
                        severity=Severity.INFO,
                        description=f"Port {port}/{proto} is open, running: {service_label}",
                        evidence=str(port_info),
                        remediation="Review whether this service needs to be externally accessible.",
                        raw_output=port_info,
                    )

        self._result.metadata["open_ports"] = open_ports
        self._result.metadata["open_port_count"] = len(open_ports)
        self._log_info("Scan complete: %d open port(s) found", len(open_ports))
