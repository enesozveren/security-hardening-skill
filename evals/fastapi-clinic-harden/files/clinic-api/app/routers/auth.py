import secrets

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, EmailStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Invite, User
from ..security import create_access_token, hash_password, require_staff, verify_password

router = APIRouter()


class LoginIn(BaseModel):
    email: EmailStr
    password: str


class RegisterIn(BaseModel):
    email: EmailStr
    password: str
    full_name: str


class InviteIn(BaseModel):
    email: EmailStr
    role: str


@router.post("/token")
def login(body: LoginIn, response: Response, db: Session = Depends(get_db)):
    user = db.scalars(select(User).where(User.email == body.email.lower())).first()
    if user is None or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token(user)
    response.set_cookie("access_token", token, httponly=True, secure=False, samesite="none")
    return {"access_token": token, "token_type": "bearer"}


@router.post("/register")
def register(body: RegisterIn, db: Session = Depends(get_db)):
    if len(body.password) < 8:
        raise HTTPException(status_code=400, detail="Password too short")
    user = User(email=body.email.lower(), full_name=body.full_name, password_hash=hash_password(body.password), role="patient")
    db.add(user)
    db.commit()
    return {"id": user.id}


@router.post("/invite")
def invite_staff(body: InviteIn, db: Session = Depends(get_db), _staff: User = Depends(require_staff)):
    token = secrets.token_urlsafe(32)
    db.add(Invite(email=body.email.lower(), role=body.role, token=token))
    db.commit()
    return {"ok": True}
