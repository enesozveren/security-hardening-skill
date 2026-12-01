import os

from fastapi import APIRouter, Depends, UploadFile

from ..config import UPLOAD_DIR
from ..models import User
from ..security import get_current_user

router = APIRouter()


@router.post("/upload")
async def upload(file: UploadFile, user: User = Depends(get_current_user)):
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    dest = os.path.join(UPLOAD_DIR, file.filename)
    with open(dest, "wb") as fh:
        fh.write(await file.read())
    return {"url": f"/static/uploads/{file.filename}"}
