"""
Scan model - represents a scanning job execution.
"""

from sqlalchemy import String, ForeignKey, JSON, DateTime, Text, Enum as SQLEnum, Integer
from sqlalchemy.orm import Mapped, mapped_column, relationship
from typing import Optional, Dict, Any
from datetime import datetime
import uuid
import enum
from .base import Base, UUIDMixin, TimestampMixin


class ScanType(str, enum.Enum):
    """Type of scan being performed."""

    DISCOVERY = "discovery"
    FINGERPRINT = "fingerprint"
    FAST_SCAN = "fast_scan"
    FULL_SCAN = "full_scan"
    CONFIRM = "confirm"
    CUSTOM = "custom"


class ScanStatus(str, enum.Enum):
    """Status of a scan job."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMEOUT = "timeout"


class Scan(Base, UUIDMixin, TimestampMixin):
    """
    Represents a scan execution.

    Tracks what was scanned, when, by whom, and the results.
    """

    __tablename__ = "scans"

    # Foreign keys
    asset_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("assets.id"))
    program_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("programs.id"), nullable=False)

    # Scan configuration
    scan_type: Mapped[ScanType] = mapped_column(SQLEnum(ScanType), nullable=False)
    templates_used: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    nuclei_tags: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)

    # Execution tracking
    worker_id: Mapped[Optional[str]] = mapped_column(String(255))
    scan_id: Mapped[str] = mapped_column(
        String(100), unique=True, nullable=False, index=True
    )  # For X-Hunter-Scan-Id header

    # Timing
    start_time: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    end_time: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    duration_seconds: Mapped[Optional[int]] = mapped_column(Integer)

    # Status
    status: Mapped[ScanStatus] = mapped_column(
        SQLEnum(ScanStatus), nullable=False, default=ScanStatus.QUEUED
    )
    error_message: Mapped[Optional[str]] = mapped_column(Text)

    # Results
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    requests_sent: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    hosts_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # Metadata
    scan_config: Mapped[Dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )  # Rate limits, timeouts, etc.
    scan_results: Mapped[Dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )  # Summary of results
    artifacts_urls: Mapped[List[str]] = mapped_column(
        JSON, nullable=False, default=list
    )  # S3 links to raw output

    # Relationships
    asset: Mapped[Optional["Asset"]] = relationship("Asset", back_populates="scans")
    program: Mapped["Program"] = relationship("Program")

    def __repr__(self) -> str:
        return f"<Scan(id={self.id}, scan_type={self.scan_type}, status={self.status})>"

    def mark_running(self, worker_id: str) -> None:
        """Mark scan as running."""
        self.status = ScanStatus.RUNNING
        self.start_time = datetime.utcnow()
        self.worker_id = worker_id

    def mark_completed(self, findings_count: int = 0, requests_sent: int = 0) -> None:
        """Mark scan as completed."""
        self.status = ScanStatus.COMPLETED
        self.end_time = datetime.utcnow()
        self.findings_count = findings_count
        self.requests_sent = requests_sent
        if self.start_time:
            self.duration_seconds = int((self.end_time - self.start_time).total_seconds())

    def mark_failed(self, error: str) -> None:
        """Mark scan as failed."""
        self.status = ScanStatus.FAILED
        self.end_time = datetime.utcnow()
        self.error_message = error
        if self.start_time:
            self.duration_seconds = int((self.end_time - self.start_time).total_seconds())
