# clinic-api

Appointment and patient-records API for a chain of physiotherapy clinics in Turkey (KVKK applies: health data is special-category personal data).

- Patients book and view their own appointments in the web app (`https://randevu.klinik-ornek.com.tr`).
- Staff (`receptionist`, `doctor`, `admin`) manage patients and generate PDF treatment reports.
- Runs with `uvicorn app.main:app` on a VM behind nginx; PostgreSQL on the same private network.
- Tests: `pytest`.
