"""
Template model - represents nuclei templates with safety tiers.
"""

from sqlalchemy import String, Text, Enum as SQLEnum, Boolean, Integer
from sqlalchemy.orm import Mapped, mapped_column
from typing import Optional
import enum
from .base import Base, UUIDMixin, TimestampMixin


class TemplateTier(int, enum.Enum):
    """
    Safety tier for nuclei templates.

    Tier 0: Fingerprint only (always safe)
    Tier 1: Fast detect, non-invasive
    Tier 2: Confirmation checks
    Tier 3: High-risk/active (requires explicit authorization)
    """

    TIER_0_FINGERPRINT = 0
    TIER_1_FAST_DETECT = 1
    TIER_2_CONFIRM = 2
    TIER_3_RESTRICTED = 3


class Template(Base, UUIDMixin, TimestampMixin):
    """
    Nuclei template metadata and safety classification.

    Templates are reviewed and categorized by tier before enabling.
    """

    __tablename__ = "templates"

    # Identification
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(500), nullable=False)
    source: Mapped[str] = mapped_column(
        String(100), nullable=False, default="custom"
    )  # nuclei-templates, custom, community

    # Classification
    tier: Mapped[TemplateTier] = mapped_column(
        SQLEnum(TemplateTier), nullable=False, index=True
    )
    vulnerability_type: Mapped[Optional[str]] = mapped_column(String(100))
    tags: Mapped[Optional[str]] = mapped_column(Text)  # Comma-separated

    # Safety review
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    reviewed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    reviewed_by: Mapped[Optional[str]] = mapped_column(String(255))
    review_notes: Mapped[Optional[str]] = mapped_column(Text)

    # Usage stats
    times_run: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_generated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    false_positives: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # Template content hash (for change detection)
    content_hash: Mapped[Optional[str]] = mapped_column(String(64))

    # Description
    description: Mapped[Optional[str]] = mapped_column(Text)
    author: Mapped[Optional[str]] = mapped_column(String(255))
    severity: Mapped[Optional[str]] = mapped_column(String(20))

    def __repr__(self) -> str:
        return f"<Template(id={self.id}, name={self.name}, tier={self.tier}, enabled={self.enabled})>"

    @property
    def false_positive_rate(self) -> float:
        """Calculate false positive rate."""
        if self.findings_generated == 0:
            return 0.0
        return self.false_positives / self.findings_generated

    def increment_usage(self) -> None:
        """Increment usage counter."""
        self.times_run += 1

    def record_finding(self, is_false_positive: bool = False) -> None:
        """Record a finding from this template."""
        self.findings_generated += 1
        if is_false_positive:
            self.false_positives += 1
