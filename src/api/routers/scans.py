"""
Scans API router - manage scan jobs.
"""

from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from typing import List
from uuid import UUID
from pydantic import BaseModel
from datetime import datetime
from src.models.database import get_db
from src.models.scan import Scan, ScanType, ScanStatus

router = APIRouter()


class ScanResponse(BaseModel):
    id: UUID
    program_id: UUID
    asset_id: UUID | None
    scan_type: ScanType
    status: ScanStatus
    findings_count: int
    start_time: datetime | None
    end_time: datetime | None

    class Config:
        from_attributes = True


@router.get("/", response_model=List[ScanResponse])
def list_scans(
    program_id: UUID | None = Query(None),
    status: ScanStatus | None = Query(None),
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
):
    """List scans, optionally filtered."""
    query = db.query(Scan)
    if program_id:
        query = query.filter(Scan.program_id == program_id)
    if status:
        query = query.filter(Scan.status == status)
    scans = query.order_by(Scan.created_at.desc()).offset(skip).limit(limit).all()
    return scans


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: UUID, db: Session = Depends(get_db)):
    """Get a specific scan."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return scan
