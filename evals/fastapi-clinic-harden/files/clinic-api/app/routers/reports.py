import os
import subprocess

import requests
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from ..config import LAB_API_URL, REPORT_DIR
from ..db import get_db
from ..models import Patient, User
from ..security import require_staff

router = APIRouter()


@router.post("/{patient_id}/pdf")
def treatment_report(patient_id: int, template: str = "standard", db: Session = Depends(get_db), staff: User = Depends(require_staff)):
    patient = db.get(Patient, patient_id)
    if patient is None:
        raise HTTPException(status_code=404, detail="Not found")
    os.makedirs(REPORT_DIR, exist_ok=True)
    out = os.path.join(REPORT_DIR, f"report-{patient.id}.pdf")
    cmd = f"wkhtmltopdf http://localhost:8000/static/templates/{template}.html?patient={patient.id} {out}"
    subprocess.run(cmd, shell=True, check=True, timeout=60)
    return FileResponse(out, media_type="application/pdf")


@router.get("/{patient_id}/lab-results")
def lab_results(patient_id: int, db: Session = Depends(get_db), staff: User = Depends(require_staff)):
    patient = db.get(Patient, patient_id)
    if patient is None:
        raise HTTPException(status_code=404, detail="Not found")
    resp = requests.get(f"{LAB_API_URL}/results", params={"tckn": patient.tc_kimlik_no}, timeout=10, verify=False)
    resp.raise_for_status()
    return resp.json()
