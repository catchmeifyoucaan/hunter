"""
Programs API router - manage bug bounty programs.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List
from uuid import UUID
from pydantic import BaseModel, Field
from src.models.database import get_db
from src.models.program import Program
from src.models.audit_log import AuditLog
import structlog

logger = structlog.get_logger()

router = APIRouter()


# Pydantic schemas
class ProgramCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    platform: str | None = None
    program_url: str | None = None
    scope_json: dict = Field(default_factory=dict)
    authorization_status: str = "pending"
    authorization_docs_link: str | None = None
    contact_email: str | None = None
    contact_telegram: str | None = None
    rate_policy: dict = Field(default_factory=dict)
    allowed_ips: list[str] = Field(default_factory=list)
    enabled_template_tiers: list[int] = Field(default_factory=lambda: [0, 1, 2])
    custom_nuclei_tags: list[str] = Field(default_factory=list)
    active: bool = True
    notes: str | None = None


class ProgramUpdate(BaseModel):
    name: str | None = None
    platform: str | None = None
    program_url: str | None = None
    scope_json: dict | None = None
    authorization_status: str | None = None
    authorization_docs_link: str | None = None
    contact_email: str | None = None
    contact_telegram: str | None = None
    rate_policy: dict | None = None
    allowed_ips: list[str] | None = None
    enabled_template_tiers: list[int] | None = None
    custom_nuclei_tags: list[str] | None = None
    active: bool | None = None
    notes: str | None = None


class ProgramResponse(BaseModel):
    id: UUID
    name: str
    platform: str | None
    program_url: str | None
    authorization_status: str
    active: bool
    scope_json: dict
    rate_policy: dict

    class Config:
        from_attributes = True


@router.post("/", response_model=ProgramResponse, status_code=status.HTTP_201_CREATED)
def create_program(program: ProgramCreate, db: Session = Depends(get_db)):
    """Create a new bug bounty program."""
    # Check for duplicate name
    existing = db.query(Program).filter(Program.name == program.name).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=f"Program '{program.name}' already exists"
        )

    db_program = Program(**program.model_dump())
    db.add(db_program)

    # Audit log
    audit = AuditLog.log_action(
        action_type="program.created",
        description=f"Created program: {program.name}",
        resource_type="program",
        resource_id=str(db_program.id),
    )
    db.add(audit)

    db.commit()
    db.refresh(db_program)

    logger.info("Program created", program_id=str(db_program.id), program_name=program.name)

    return db_program


@router.get("/", response_model=List[ProgramResponse])
def list_programs(
    skip: int = 0, limit: int = 100, active_only: bool = True, db: Session = Depends(get_db)
):
    """List all programs."""
    query = db.query(Program)
    if active_only:
        query = query.filter(Program.active == True)
    programs = query.offset(skip).limit(limit).all()
    return programs


@router.get("/{program_id}", response_model=ProgramResponse)
def get_program(program_id: UUID, db: Session = Depends(get_db)):
    """Get a specific program by ID."""
    program = db.query(Program).filter(Program.id == program_id).first()
    if not program:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Program not found")
    return program


@router.patch("/{program_id}", response_model=ProgramResponse)
def update_program(program_id: UUID, program_update: ProgramUpdate, db: Session = Depends(get_db)):
    """Update a program."""
    program = db.query(Program).filter(Program.id == program_id).first()
    if not program:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Program not found")

    update_data = program_update.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        setattr(program, key, value)

    audit = AuditLog.log_action(
        action_type="program.updated",
        description=f"Updated program: {program.name}",
        resource_type="program",
        resource_id=str(program.id),
        details=update_data,
    )
    db.add(audit)

    db.commit()
    db.refresh(program)

    logger.info("Program updated", program_id=str(program.id), updates=update_data)

    return program


@router.delete("/{program_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_program(program_id: UUID, db: Session = Depends(get_db)):
    """Delete a program (soft delete by marking inactive)."""
    program = db.query(Program).filter(Program.id == program_id).first()
    if not program:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Program not found")

    program.active = False

    audit = AuditLog.log_action(
        action_type="program.deleted",
        description=f"Deleted program: {program.name}",
        resource_type="program",
        resource_id=str(program.id),
    )
    db.add(audit)

    db.commit()

    logger.info("Program deleted", program_id=str(program.id))

    return None
