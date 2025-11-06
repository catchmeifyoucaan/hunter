"""
Asset model - represents a discovered target (subdomain, IP, etc.).
"""

from sqlalchemy import String, ForeignKey, JSON, DateTime, Text, Integer
from sqlalchemy.orm import Mapped, mapped_column, relationship
from typing import Optional, Dict, Any, List
from datetime import datetime
import uuid
from .base import Base, UUIDMixin, TimestampMixin


class Asset(Base, UUIDMixin, TimestampMixin):
    """
    Represents a discovered asset (subdomain, host, IP).

    Assets are linked to programs and track fingerprint/technology info.
    """

    __tablename__ = "assets"

    # Foreign key
    program_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("programs.id"), nullable=False)

    # Asset identification
    fqdn: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    ip_addresses: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    ports: Mapped[List[int]] = mapped_column(JSON, nullable=False, default=list)

    # Resolution status
    resolved: Mapped[bool] = mapped_column(default=False, nullable=False)
    resolution_attempted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    resolution_error: Mapped[Optional[str]] = mapped_column(Text)

    # Fingerprint & technology detection
    fingerprint_summary: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    # Example: {"technologies": ["nginx", "node.js"], "frameworks": ["express"], "cdn": "cloudflare"}

    technologies: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    http_status: Mapped[Optional[int]] = mapped_column(Integer)
    http_title: Mapped[Optional[str]] = mapped_column(Text)
    http_headers: Mapped[Dict[str, str]] = mapped_column(JSON, nullable=False, default=dict)

    # Categorization
    tags: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    # Example: ["high-priority", "login-page", "api-endpoint"]

    asset_type: Mapped[str] = mapped_column(
        String(50), nullable=False, default="subdomain"
    )  # subdomain, ip, url

    # Discovery metadata
    discovered_via: Mapped[Optional[str]] = mapped_column(
        String(100)
    )  # amass, subfinder, manual, etc.
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_scanned_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    # Status
    active: Mapped[bool] = mapped_column(default=True, nullable=False)
    notes: Mapped[Optional[str]] = mapped_column(Text)

    # Relationships
    program: Mapped["Program"] = relationship("Program", back_populates="assets")
    scans: Mapped[List["Scan"]] = relationship(
        "Scan", back_populates="asset", cascade="all, delete-orphan"
    )
    findings: Mapped[List["Finding"]] = relationship(
        "Finding", back_populates="asset", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Asset(id={self.id}, fqdn={self.fqdn}, program_id={self.program_id})>"

    def has_technology(self, tech: str) -> bool:
        """Check if asset has a specific technology."""
        return tech.lower() in [t.lower() for t in self.technologies]

    def add_tag(self, tag: str) -> None:
        """Add a tag if not already present."""
        if tag not in self.tags:
            self.tags.append(tag)
