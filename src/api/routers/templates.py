"""
Templates API router - manage nuclei templates.
"""

from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from typing import List
from uuid import UUID
from pydantic import BaseModel
from src.models.database import get_db
from src.models.template import Template, TemplateTier

router = APIRouter()


class TemplateResponse(BaseModel):
    id: UUID
    name: str
    tier: TemplateTier
    enabled: bool
    reviewed: bool
    vulnerability_type: str | None
    times_run: int
    findings_generated: int
    false_positives: int

    class Config:
        from_attributes = True


@router.get("/", response_model=List[TemplateResponse])
def list_templates(
    tier: TemplateTier | None = Query(None),
    enabled_only: bool = True,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
):
    """List templates, optionally filtered by tier."""
    query = db.query(Template)
    if tier is not None:
        query = query.filter(Template.tier == tier)
    if enabled_only:
        query = query.filter(Template.enabled == True)
    templates = query.offset(skip).limit(limit).all()
    return templates


@router.get("/{template_id}", response_model=TemplateResponse)
def get_template(template_id: UUID, db: Session = Depends(get_db)):
    """Get a specific template."""
    template = db.query(Template).filter(Template.id == template_id).first()
    if not template:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found")
    return template


@router.patch("/{template_id}/enable")
def enable_template(template_id: UUID, enabled: bool, db: Session = Depends(get_db)):
    """Enable or disable a template."""
    template = db.query(Template).filter(Template.id == template_id).first()
    if not template:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found")

    if not template.reviewed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Template must be reviewed before enabling",
        )

    template.enabled = enabled
    db.commit()

    return {"id": template.id, "enabled": template.enabled}
