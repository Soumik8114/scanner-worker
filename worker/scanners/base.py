"""
Base scanner class providing shared infrastructure for all scanner modules.
"""

import logging
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Finding:
    """Represents a single vulnerability or finding discovered during a scan."""

    title: str
    severity: Severity
    description: str
    scanner: str
    target: str

    # Optional enrichment
    evidence: str = ""
    remediation: str = ""
    cve_ids: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    raw_output: dict[str, Any] = field(default_factory=dict)

    # Auto-populated
    finding_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    discovered_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "severity": self.severity.value,
            "description": self.description,
            "scanner": self.scanner,
            "target": self.target,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cve_ids": self.cve_ids,
            "references": self.references,
            "raw_output": self.raw_output,
            "discovered_at": self.discovered_at,
        }


@dataclass
class ScanResult:
    """Aggregated result returned by a scanner after completion."""

    scanner_name: str
    target: str
    status: ScanStatus
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    duration_seconds: float = 0.0
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    completed_at: str = ""

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def add_error(self, error: str) -> None:
        self.errors.append(error)
        logger.error("[%s] %s", self.scanner_name, error)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner_name": self.scanner_name,
            "target": self.target,
            "status": self.status.value,
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
            "metadata": self.metadata,
            "duration_seconds": self.duration_seconds,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "finding_count": len(self.findings),
            "severity_summary": self._severity_summary(),
        }

    def _severity_summary(self) -> dict[str, int]:
        summary = {s.value: 0 for s in Severity}
        for f in self.findings:
            summary[f.severity.value] += 1
        return summary


class BaseScanner(ABC):
    """
    Abstract base class for all scanners.

    Subclasses must implement `run_scan()`. The public entry point is `execute()`,
    which wraps the scan with timing, status tracking, and error handling.
    """

    NAME: str = "base"

    def __init__(self, target: str, options: dict[str, Any] | None = None):
        self.target = target
        self.options = options or {}
        self._result = ScanResult(
            scanner_name=self.NAME,
            target=target,
            status=ScanStatus.PENDING,
        )
        self._logger = logging.getLogger(f"scanner.{self.NAME}")

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def execute(self) -> ScanResult:
        """
        Main entry point. Wraps `run_scan()` with lifecycle management.
        """
        self._logger.info("Starting scan: target=%s", self.target)
        self._result.status = ScanStatus.RUNNING
        start = time.monotonic()

        try:
            self.run_scan()
            self._result.status = ScanStatus.COMPLETED
        except Exception as exc:  # noqa: BLE001
            self._result.status = ScanStatus.FAILED
            self._result.add_error(f"Unhandled exception: {exc}")
            self._logger.exception("Scan failed: target=%s", self.target)
        finally:
            elapsed = time.monotonic() - start
            self._result.duration_seconds = round(elapsed, 3)
            self._result.completed_at = datetime.now(timezone.utc).isoformat()
            self._logger.info(
                "Scan finished: target=%s status=%s duration=%.2fs findings=%d",
                self.target,
                self._result.status.value,
                elapsed,
                len(self._result.findings),
            )

        return self._result

    # ------------------------------------------------------------------
    # Abstract methods
    # ------------------------------------------------------------------

    @abstractmethod
    def run_scan(self) -> None:
        """
        Perform the actual scan. Subclasses should call `self._add_finding()`
        for each discovered issue and `self._result.add_error()` for non-fatal errors.
        """

    # ------------------------------------------------------------------
    # Helper utilities available to subclasses
    # ------------------------------------------------------------------

    def _add_finding(
        self,
        title: str,
        severity: Severity,
        description: str,
        evidence: str = "",
        remediation: str = "",
        cve_ids: list[str] | None = None,
        references: list[str] | None = None,
        raw_output: dict[str, Any] | None = None,
    ) -> Finding:
        finding = Finding(
            title=title,
            severity=severity,
            description=description,
            scanner=self.NAME,
            target=self.target,
            evidence=evidence,
            remediation=remediation,
            cve_ids=cve_ids or [],
            references=references or [],
            raw_output=raw_output or {},
        )
        self._result.add_finding(finding)
        self._logger.debug(
            "Finding recorded: [%s] %s on %s", severity.value.upper(), title, self.target
        )
        return finding

    def _log_info(self, msg: str, *args: Any) -> None:
        self._logger.info(msg, *args)

    def _log_warning(self, msg: str, *args: Any) -> None:
        self._logger.warning(msg, *args)

    def _log_error(self, msg: str, *args: Any) -> None:
        self._logger.error(msg, *args)

    def _get_option(self, key: str, default: Any = None) -> Any:
        return self.options.get(key, default)
