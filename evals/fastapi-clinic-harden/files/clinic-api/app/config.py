import os

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql+psycopg2://clinic_app:clinic@localhost/clinic")
SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key-change-me")
ACCESS_TOKEN_DAYS = 30
LAB_API_URL = os.getenv("LAB_API_URL", "https://lab-partner.example/api")
UPLOAD_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "static", "uploads")
REPORT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")
