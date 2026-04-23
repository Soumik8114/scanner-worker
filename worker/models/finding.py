"""
Database models for storing scan findings and results.
"""
from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, Enum, Float
from sqlalchemy.dialects.postgresql import JSON
from worker.connections import Base
import enum


class SeverityLevel(str, enum.Enum):
    """Severity levels for findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingModel(Base):
    """SQLAlchemy model for storing vulnerability findings."""

    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(String(255), index=True, nullable=False)
    target = Column(String(512), index=True, nullable=False)
    scanner_name = Column(String(100), index=True, nullable=False)
    title = Column(String(512), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(Enum(SeverityLevel), nullable=False, index=True)
    evidence = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    cwe = Column(String(20), nullable=True)
    cvss_score = Column(Float, nullable=True)
    extra_data = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def __repr__(self):
        return f"<Finding(id={self.id}, title={self.title}, severity={self.severity})>"

    def to_dict(self):
        """Convert model to dictionary."""
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "target": self.target,
            "scanner_name": self.scanner_name,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value if self.severity else None,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "cvss_score": self.cvss_score,
            "extra_data": self.extra_data,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class ScanResultModel(Base):
    """SQLAlchemy model for storing scan results."""

    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(String(255), unique=True, index=True, nullable=False)
    target = Column(String(512), nullable=False)
    scanner_name = Column(String(100), nullable=False)
    status = Column(String(50), nullable=False, index=True)
    duration_seconds = Column(Float, nullable=True)
    findings_count = Column(Integer, default=0)
    errors = Column(Text, nullable=True)
    result_uri = Column(String(512), nullable=True)  # URI for detailed results (local or remote)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    completed_at = Column(DateTime, nullable=True)

    def __repr__(self):
        return f"<ScanResult(scan_id={self.scan_id}, status={self.status})>"

    def to_dict(self):
        """Convert model to dictionary."""
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "target": self.target,
            "scanner_name": self.scanner_name,
            "status": self.status,
            "duration_seconds": self.duration_seconds,
            "findings_count": self.findings_count,
            "errors": self.errors,
            "result_uri": self.result_uri,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }
