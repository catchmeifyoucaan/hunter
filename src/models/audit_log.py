"""
Audit log model - tracks all significant actions for compliance.
"""

from sqlalchemy import String, Text, JSON, Integer
from sqlalchemy.orm import Mapped, mapped_column
from typing import Optional, Dict, Any
from .base import Base, UUIDMixin, TimestampMixin


class AuditLog(Base, UUIDMixin, TimestampMixin):
    """
    Audit log for compliance and security tracking.

    Records all significant actions in the system.
    """

    __tablename__ = "audit_logs"

    # Actor
    user_id: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    user_email: Mapped[Optional[str]] = mapped_column(String(255))
    worker_id: Mapped[Optional[str]] = mapped_column(String(255))
    ip_address: Mapped[Optional[str]] = mapped_column(String(45))  # IPv6 max length

    # Action
    action_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    # Examples: "scan.started", "finding.created", "program.updated", "template.enabled"

    resource_type: Mapped[Optional[str]] = mapped_column(String(100))  # program, asset, finding
    resource_id: Mapped[Optional[str]] = mapped_column(String(100))

    # Details
    description: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    # Result
    success: Mapped[bool] = mapped_column(nullable=False, default=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text)

    # Metadata
    http_method: Mapped[Optional[str]] = mapped_column(String(10))
    http_path: Mapped[Optional[str]] = mapped_column(Text)
    http_status: Mapped[Optional[int]] = mapped_column(Integer)
    user_agent: Mapped[Optional[str]] = mapped_column(Text)

    def __repr__(self) -> str:
        return f"<AuditLog(id={self.id}, action_type={self.action_type}, user_id={self.user_id})>"

    @classmethod
    def log_action(
        cls,
        action_type: str,
        description: str,
        user_id: Optional[str] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        success: bool = True,
    ) -> "AuditLog":
        """Helper to create audit log entry."""
        return cls(
            action_type=action_type,
            description=description,
            user_id=user_id,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details or {},
            success=success,
        )
