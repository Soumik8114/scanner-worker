"""
Celery task dispatcher that receives jobs from queue and routes to correct scanner.
"""
import json
import logging
import uuid
from datetime import datetime
from celery import shared_task, current_task
from worker.celery_app import celery_app
from worker.connections import SessionLocal, cache
from worker.models import FindingModel, ScanResultModel
from worker.scanners import (
    SQLiXSSScanner,
    SSLTLSAuditor,
    PortScanner,
    FileUploadScanner,
    MisconfigScanner,
    AuthBypassScanner,
)

logger = logging.getLogger(__name__)

SCANNER_MAP = {
    "sqli_xss": SQLiXSSScanner,
    "ssl_tls": SSLTLSAuditor,
    "port_scan": PortScanner,
    "file_upload": FileUploadScanner,
    "misconfig": MisconfigScanner,
    "auth_bypass": AuthBypassScanner,
}


@celery_app.task(bind=True, name="worker.tasks.scan_dispatcher.dispatch_scan")
def dispatch_scan(self, target: str, scanner_type: str, options: dict = None):
    """
    Main dispatcher task that routes scan jobs to appropriate scanner.

    Args:
        target: Target URL to scan
        scanner_type: Type of scanner to use (sqli_xss, ssl_tls, port_scan, etc.)
        options: Optional configuration for the scanner
    """
    scan_id = str(uuid.uuid4())
    db = SessionLocal()

    try:
        logger.info(f"Dispatching scan: {scan_id} | Type: {scanner_type} | Target: {target}")

        # Create scan result record
        scan_result = ScanResultModel(
            scan_id=scan_id,
            target=target,
            scanner_name=scanner_type,
            status="running",
        )
        db.add(scan_result)
        db.commit()

        # Update cache with scan status
        cache.set(f"scan:{scan_id}", {"status": "running", "progress": 0}, ttl=3600)

        # Get scanner class
        scanner_class = SCANNER_MAP.get(scanner_type)
        if not scanner_class:
            raise ValueError(f"Unknown scanner type: {scanner_type}")

        # Execute scanner
        logger.info(f"Executing scanner: {scanner_type}")
        scanner = scanner_class(target, options=options or {})
        result = scanner.execute()

        # Store findings in database
        findings_count = 0
        for finding in result.findings:
            finding_model = FindingModel(
                scan_id=scan_id,
                target=target,
                scanner_name=scanner_type,
                title=finding.title,
                description=finding.description,
                severity=finding.severity,
                evidence=finding.evidence,
                remediation=finding.remediation,
                cwe=finding.cwe if hasattr(finding, "cwe") else None,
                cvss_score=finding.cvss_score if hasattr(finding, "cvss_score") else None,
                extra_data=finding.metadata if hasattr(finding, "metadata") else None,
            )
            db.add(finding_model)
            findings_count += 1

        # Update scan result
        scan_result.status = result.status.value
        scan_result.duration_seconds = result.duration_seconds
        scan_result.findings_count = findings_count
        scan_result.errors = result.errors
        scan_result.completed_at = datetime.utcnow()



        db.commit()

        # Update cache with final status
        cache.set(
            f"scan:{scan_id}",
            {
                "status": "completed",
                "findings_count": findings_count,
                "result": result.to_dict(),
            },
            ttl=86400,
        )

        logger.info(f"Scan completed: {scan_id} | Findings: {findings_count}")
        return {
            "scan_id": scan_id,
            "status": "completed",
            "findings_count": findings_count,
            "duration_seconds": result.duration_seconds,
        }

    except Exception as e:
        logger.error(f"Scan failed: {scan_id} | Error: {str(e)}")

        # Update scan result with error
        if "scan_result" in locals():
            scan_result.status = "failed"
            scan_result.errors = str(e)
            scan_result.completed_at = datetime.utcnow()
            db.commit()

        cache.set(f"scan:{scan_id}", {"status": "failed", "error": str(e)}, ttl=3600)

        return {"scan_id": scan_id, "status": "failed", "error": str(e)}

    finally:
        db.close()


@celery_app.task(bind=True, name="worker.tasks.scan_dispatcher.sqli_xss_scan")
def sqli_xss_scan(self, target: str, options: dict = None):
    """SQLi/XSS specific task."""
    return dispatch_scan(target, "sqli_xss", options)


@celery_app.task(bind=True, name="worker.tasks.scan_dispatcher.ssl_tls_scan")
def ssl_tls_scan(self, target: str, options: dict = None):
    """SSL/TLS specific task."""
    return dispatch_scan(target, "ssl_tls", options)


@celery_app.task(bind=True, name="worker.tasks.scan_dispatcher.port_scan")
def port_scan(self, target: str, options: dict = None):
    """Port scan specific task."""
    return dispatch_scan(target, "port_scan", options)


@celery_app.task(bind=True, name="worker.tasks.scan_dispatcher.file_upload_scan")
def file_upload_scan(self, target: str, options: dict = None):
    """File upload specific task."""
    return dispatch_scan(target, "file_upload", options)


@celery_app.task(bind=True, name="worker.tasks.scan_dispatcher.auth_bypass_scan")
def auth_bypass_scan(self, target: str, options: dict = None):
    """Auth bypass specific task."""
    return dispatch_scan(target, "auth_bypass", options)


@celery_app.task(bind=True, name="worker.tasks.scan_dispatcher.misconfig_scan")
def misconfig_scan(self, target: str, options: dict = None):
    """Misconfiguration specific task."""
    return dispatch_scan(target, "misconfig", options)
