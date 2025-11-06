"""
Program model - represents a bug bounty program.
"""

from sqlalchemy import String, Text, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from typing import Optional, Dict, Any, List
from .base import Base, UUIDMixin, TimestampMixin


class Program(Base, UUIDMixin, TimestampMixin):
    """
    Bug bounty program configuration.

    Stores program details, scope, authorization, and rate limits.
    """

    __tablename__ = "programs"

    # Basic info
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    platform: Mapped[Optional[str]] = mapped_column(String(100))  # hackerone, bugcrowd, private
    program_url: Mapped[Optional[str]] = mapped_column(Text)

    # Scope definition
    scope_json: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    # Example: {"in_scope": ["*.example.com", "api.example.com"], "out_of_scope": ["test.example.com"]}

    # Authorization & compliance
    authorization_status: Mapped[str] = mapped_column(
        String(50), nullable=False, default="pending"
    )  # pending, authorized, expired
    authorization_docs_link: Mapped[Optional[str]] = mapped_column(Text)
    contact_email: Mapped[Optional[str]] = mapped_column(String(255))
    contact_telegram: Mapped[Optional[str]] = mapped_column(String(255))

    # Rate limiting & scanning policy
    rate_policy: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    # Example: {"max_requests_per_second": 10, "max_concurrent": 5, "respect_retry_after": true}

    allowed_ips: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    # IP whitelist for scanning

    # Scanning configuration
    enabled_template_tiers: Mapped[List[int]] = mapped_column(
        JSON, nullable=False, default=[0, 1, 2]
    )  # Which template tiers are allowed
    custom_nuclei_tags: Mapped[List[str]] = mapped_column(
        JSON, nullable=False, default=list
    )  # Additional nuclei tags to run

    # Status
    active: Mapped[bool] = mapped_column(default=True, nullable=False)
    notes: Mapped[Optional[str]] = mapped_column(Text)

    # Relationships
    assets: Mapped[List["Asset"]] = relationship(
        "Asset", back_populates="program", cascade="all, delete-orphan"
    )
    findings: Mapped[List["Finding"]] = relationship(
        "Finding", back_populates="program", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Program(id={self.id}, name={self.name}, active={self.active})>"

    def is_in_scope(self, fqdn: str) -> bool:
        """Check if a domain is in scope for this program."""
        # TODO: Implement scope matching logic with wildcard support
        in_scope = self.scope_json.get("in_scope", [])
        out_of_scope = self.scope_json.get("out_of_scope", [])

        # Simple implementation - enhance with wildcard matching
        if fqdn in out_of_scope:
            return False

        for pattern in in_scope:
            if pattern.startswith("*."):
                domain = pattern[2:]
                if fqdn.endswith(domain) or fqdn == domain:
                    return True
            elif fqdn == pattern:
                return True

        return False
