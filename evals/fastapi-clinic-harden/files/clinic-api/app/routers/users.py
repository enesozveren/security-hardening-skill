from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import User
from ..security import get_current_user

router = APIRouter()


@router.get("/me")
def me(user: User = Depends(get_current_user)):
    return {"id": user.id, "email": user.email, "full_name": user.full_name, "phone": user.phone, "role": user.role}


@router.patch("/me")
def update_me(changes: dict, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    for field, value in changes.items():
        setattr(user, field, value)
    db.commit()
    return {"id": user.id, "email": user.email, "full_name": user.full_name, "phone": user.phone, "role": user.role}
