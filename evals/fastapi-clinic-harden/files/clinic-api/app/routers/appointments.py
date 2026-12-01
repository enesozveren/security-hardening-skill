from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Appointment, Patient, User
from ..security import get_current_user

router = APIRouter()


class AppointmentOut(BaseModel):
    id: int
    starts_at: datetime
    clinic: str
    notes: str | None


@router.get("/mine", response_model=list[AppointmentOut])
def my_appointments(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    stmt = select(Appointment).join(Patient, Patient.id == Appointment.patient_id).where(Patient.user_id == user.id)
    return db.scalars(stmt).all()


@router.get("/{appointment_id}", response_model=AppointmentOut)
def get_appointment(appointment_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    appt = db.get(Appointment, appointment_id)
    if appt is None:
        raise HTTPException(status_code=404, detail="Not found")
    return appt


@router.delete("/{appointment_id}")
def cancel_appointment(appointment_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    stmt = (
        select(Appointment)
        .join(Patient, Patient.id == Appointment.patient_id)
        .where(Appointment.id == appointment_id, Patient.user_id == user.id)
    )
    appt = db.scalars(stmt).first()
    if appt is None:
        raise HTTPException(status_code=404, detail="Not found")
    db.delete(appt)
    db.commit()
    return {"ok": True}
