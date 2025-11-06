"""
Confirmation model - represents a confirmation check for a finding.
"""

from sqlalchemy import String, ForeignKey, Text, Boolean, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from typing import Optional, Dict, Any
import uuid
from .base import Base, UUIDMixin, TimestampMixin


class Confirmation(Base, UUIDMixin, TimestampMixin):
    """
    Represents a confirmation attempt for a finding.

    Multiple confirmations reduce false positives.
    """

    __tablename__ = "confirmations"

    # Foreign key
    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id"), nullable=False, index=True
    )

    # Confirmation method
    method: Mapped[str] = mapped_column(String(100), nullable=False)
    # Examples: "template:confirm_ssrf", "http_regex", "secondary_client", "manual_verify"

    tool: Mapped[Optional[str]] = mapped_column(String(100))  # nuclei, httpx, custom, manual

    # Result
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    confidence_score: Mapped[Optional[float]] = mapped_column()  # 0.0 to 1.0

    # Evidence
    evidence: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    evidence_link: Mapped[Optional[str]] = mapped_column(Text)  # S3 URL to artifacts
    error_message: Mapped[Optional[str]] = mapped_column(Text)

    # Metadata
    performed_by: Mapped[Optional[str]] = mapped_column(String(255))  # worker_id or username
    notes: Mapped[Optional[str]] = mapped_column(Text)

    # Relationships
    finding: Mapped["Finding"] = relationship("Finding", back_populates="confirmations")

    def __repr__(self) -> str:
        return f"<Confirmation(id={self.id}, finding_id={self.finding_id}, method={self.method}, passed={self.passed})>"
