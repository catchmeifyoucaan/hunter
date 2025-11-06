"""
Assets API router - manage discovered assets.
"""

from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from typing import List
from uuid import UUID
from pydantic import BaseModel
from datetime import datetime
from src.models.database import get_db
from src.models.asset import Asset
from src.models.program import Program

router = APIRouter()


class AssetResponse(BaseModel):
    id: UUID
    program_id: UUID
    fqdn: str
    ip_addresses: list[str]
    resolved: bool
    technologies: list[str]
    tags: list[str]
    active: bool

    class Config:
        from_attributes = True


@router.get("/", response_model=List[AssetResponse])
def list_assets(
    program_id: UUID | None = Query(None),
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
):
    """List assets, optionally filtered by program."""
    query = db.query(Asset)
    if program_id:
        query = query.filter(Asset.program_id == program_id)
    assets = query.filter(Asset.active == True).offset(skip).limit(limit).all()
    return assets


@router.get("/{asset_id}", response_model=AssetResponse)
def get_asset(asset_id: UUID, db: Session = Depends(get_db)):
    """Get a specific asset."""
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    return asset
