"""
Finding model - represents a discovered vulnerability or issue.
"""

from sqlalchemy import String, ForeignKey, JSON, Text, Enum as SQLEnum, Float, Boolean
from sqlalchemy.orm import Mapped, mapped_column, relationship
from typing import Optional, Dict, Any, List
import uuid
import enum
from .base import Base, UUIDMixin, TimestampMixin


class Severity(str, enum.Enum):
    """Severity classification for findings."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingStatus(str, enum.Enum):
    """Status of a finding in the workflow."""

    NEW = "new"
    CONFIRMING = "confirming"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    DUPLICATE = "duplicate"
    TRIAGED = "triaged"
    SUBMITTED = "submitted"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    RESOLVED = "resolved"


class Finding(Base, UUIDMixin, TimestampMixin):
    """
    Represents a discovered vulnerability or security issue.

    Findings are linked to programs and assets, and go through
    a confirmation and triage workflow.
    """

    __tablename__ = "findings"

    # Foreign keys
    program_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("programs.id"), nullable=False, index=True
    )
    asset_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("assets.id"), index=True)
    scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("scans.id"))

    # Classification
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    severity: Mapped[Severity] = mapped_column(
        SQLEnum(Severity), nullable=False, index=True
    )
    confidence: Mapped[float] = mapped_column(Float, nullable=False)  # 0.0 to 1.0

    # Details
    description: Mapped[str] = mapped_column(Text, nullable=False)
    impact: Mapped[Optional[str]] = mapped_column(Text)
    remediation: Mapped[Optional[str]] = mapped_column(Text)

    # Evidence
    evidence: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    # Example: {"request": "...", "response": "...", "matched": "..."}

    evidence_links: Mapped[List[str]] = mapped_column(
        JSON, nullable=False, default=list
    )  # S3 URLs
    screenshots: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)

    # Technical details
    vulnerability_type: Mapped[Optional[str]] = mapped_column(
        String(100), index=True
    )  # SSRF, XSS, SQLi, etc.
    cwe_id: Mapped[Optional[str]] = mapped_column(String(20))
    cvss_score: Mapped[Optional[float]] = mapped_column(Float)

    # Scanner metadata
    templates_matched: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    nuclei_severity: Mapped[Optional[str]] = mapped_column(String(20))  # Original nuclei severity

    # AI Triage
    created_by_ai: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ai_analysis: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    # Example: {"reasoning": "...", "fp_probability": 0.05, "recommended_confirmations": [...]}

    poc_stub: Mapped[Optional[str]] = mapped_column(Text)  # Generated PoC (non-exploit)

    # Status & workflow
    status: Mapped[FindingStatus] = mapped_column(
        SQLEnum(FindingStatus), nullable=False, default=FindingStatus.NEW, index=True
    )
    assigned_to: Mapped[Optional[str]] = mapped_column(String(255))
    reviewed_by: Mapped[Optional[str]] = mapped_column(String(255))

    # Submission tracking
    submitted_to_platform: Mapped[Optional[str]] = mapped_column(String(100))
    submission_id: Mapped[Optional[str]] = mapped_column(String(255))
    bounty_amount: Mapped[Optional[float]] = mapped_column(Float)

    # Deduplication
    fingerprint_hash: Mapped[Optional[str]] = mapped_column(
        String(64), index=True
    )  # Hash for deduplication

    # Metadata
    tags: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    notes: Mapped[Optional[str]] = mapped_column(Text)

    # Relationships
    program: Mapped["Program"] = relationship("Program", back_populates="findings")
    asset: Mapped[Optional["Asset"]] = relationship("Asset", back_populates="findings")
    confirmations: Mapped[List["Confirmation"]] = relationship(
        "Confirmation", back_populates="finding", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Finding(id={self.id}, severity={self.severity}, status={self.status}, title={self.title[:50]})>"

    @property
    def is_critical_or_high(self) -> bool:
        """Check if finding is critical or high severity."""
        return self.severity in [Severity.CRITICAL, Severity.HIGH]

    @property
    def requires_human_review(self) -> bool:
        """Check if finding requires human review before submission."""
        return self.is_critical_or_high and self.confidence < 0.95

    def calculate_fingerprint(self) -> str:
        """Calculate fingerprint hash for deduplication."""
        import hashlib

        # Combine key attributes for fingerprint
        data = f"{self.vulnerability_type}:{self.title}:{self.program_id}"
        return hashlib.sha256(data.encode()).hexdigest()
