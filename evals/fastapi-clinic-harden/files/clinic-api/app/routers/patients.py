import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Patient, User
from ..security import require_staff

router = APIRouter()
log = logging.getLogger("clinic.patients")


class PatientIn(BaseModel):
    full_name: str = Field(min_length=2, max_length=200)
    tc_kimlik_no: str = Field(pattern=r"^\d{11}$")
    birth_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    diagnosis_notes: str | None = Field(default=None, max_length=5000)


@router.get("/search")
def search(q: str, db: Session = Depends(get_db), staff: User = Depends(require_staff)):
    rows = db.execute(text(f"SELECT id, full_name, birth_date FROM patients WHERE full_name ILIKE '%{q}%' LIMIT 50")).mappings().all()
    return list(rows)


@router.get("/{patient_id}")
def get_patient(patient_id: int, db: Session = Depends(get_db), staff: User = Depends(require_staff)):
    row = db.execute(text("SELECT * FROM patients WHERE id = :id"), {"id": patient_id}).mappings().first()
    if row is None:
        raise HTTPException(status_code=404, detail="Not found")
    return dict(row)


@router.post("")
def create_patient(body: PatientIn, db: Session = Depends(get_db), staff: User = Depends(require_staff)):
    patient = Patient(**body.model_dump())
    db.add(patient)
    db.commit()
    log.info("patient created by %s: %s", staff.email, body.model_dump())
    return {"id": patient.id}
