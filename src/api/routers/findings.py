"""
Findings API router - manage discovered vulnerabilities.
"""

from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from typing import List
from uuid import UUID
from pydantic import BaseModel
from datetime import datetime
from src.models.database import get_db
from src.models.finding import Finding, Severity, FindingStatus

router = APIRouter()


class FindingResponse(BaseModel):
    id: UUID
    program_id: UUID
    asset_id: UUID | None
    title: str
    severity: Severity
    confidence: float
    status: FindingStatus
    vulnerability_type: str | None
    created_by_ai: bool

    class Config:
        from_attributes = True


class FindingDetail(FindingResponse):
    description: str
    evidence: dict
    poc_stub: str | None
    templates_matched: list[str]

    class Config:
        from_attributes = True


@router.get("/", response_model=List[FindingResponse])
def list_findings(
    program_id: UUID | None = Query(None),
    severity: Severity | None = Query(None),
    status: FindingStatus | None = Query(None),
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
):
    """List findings, optionally filtered."""
    query = db.query(Finding)
    if program_id:
        query = query.filter(Finding.program_id == program_id)
    if severity:
        query = query.filter(Finding.severity == severity)
    if status:
        query = query.filter(Finding.status == status)
    findings = query.order_by(Finding.created_at.desc()).offset(skip).limit(limit).all()
    return findings


@router.get("/{finding_id}", response_model=FindingDetail)
def get_finding(finding_id: UUID, db: Session = Depends(get_db)):
    """Get a specific finding with full details."""
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    return finding


@router.patch("/{finding_id}/status")
def update_finding_status(
    finding_id: UUID, new_status: FindingStatus, db: Session = Depends(get_db)
):
    """Update finding status."""
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    finding.status = new_status
    db.commit()

    return {"id": finding.id, "status": finding.status}
