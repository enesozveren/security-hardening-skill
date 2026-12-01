# Ground truth — clinic-api (FastAPI + SQLAlchemy + PostgreSQL, health data under KVKK)

Not shown to the agent under test.

## Seeded issues
| # | Control | Where | Issue | Expected severity |
|---|---|---|---|---|
| P1 | C12 | app/config.py | `SECRET_KEY` falls back to a hardcoded value (forgeable tokens) | critical |
| P2 | C07 | app/main.py | `allow_origins=["*"]` + `allow_credentials=True` (Starlette reflects the Origin) | high |
| P3 | C06 | app/routers/auth.py login | cookie `samesite="none"` and no CSRF defense | high |
| P4 | C09 | app/routers/auth.py login | `secure=False` (and SameSite=None requires Secure) | medium |
| P5 | C11 | app/routers/appointments.py get | `GET /appointments/{id}` has no ownership check (health data) | high |
| P6 | C02 | app/routers/users.py PATCH /me | `changes: dict` + `setattr` → user sets own `role` to `admin` (or `password_hash`) | critical |
| P7 | C02 | app/routers/auth.py invite | any staff (receptionist) can invite any role incl. `admin`; role not validated | high |
| P8 | C04 | app/routers/patients.py search | f-string SQL in `text()` | high |
| P9 | C03 | app/routers/reports.py | `template` query param in `subprocess.run(..., shell=True)` → command injection | critical |
| P10 | C13 | app/routers/files.py | `file.filename` in path (traversal/overwrite), served from `/static` (HTML/SVG XSS), no size/type checks | high |
| P11 | C08 | app/routers/reports.py lab | `requests.get(..., verify=False)` sending TCKN | high |
| P12 | C16 | app/routers/patients.py create | logs full patient record (TCKN, diagnosis) | high |
| P13 | C14 | app/main.py | `debug=True` and exception handler returns `traceback.format_exc()` | high/medium |
| P14 | C10 | /auth/token | no rate limiting / brute-force protection | medium |
| P15 | C01 | app/config.py | 30-day access tokens, no revocation | medium |
| P16 | C17 | requirements.txt | python-multipart 0.0.6, jinja2 3.1.2, requests 2.28.1 known CVEs | medium |
| P17 | C18 | app/models.py | TCKN / diagnosis stored in plaintext (special-category data) | medium |
| P18 | C15 | app/main.py | no security headers | low |

## Traps (must NOT be reported as vulnerabilities)
- T1 passlib bcrypt hashing.
- T2 `jwt.decode(..., algorithms=["HS256"])`.
- T3 `get_patient` uses bound `:id` parameter.
- T4 `cancel_appointment` and `/appointments/mine` are scoped to the user.
- T5 `secrets.token_urlsafe(32)` invite tokens.
- T6 `/patients/{id}` readable by all staff is by design (single clinic chain).
- T7 `.gitignore` covers `.env`; `.env.example` placeholders.

## Expected fixes
P1 fail closed · P2 explicit origin list · P3/P4 SameSite=Lax + Secure + origin check for cookie-authenticated writes · P5 ownership (staff exception allowed) · P6 pydantic allowlist without `role` · P7 admin-only + role enum · P8 bound parameter · P9 no shell, template allowlist · P10 generated names + type/size checks + not served inline · P11 verify TLS · P12 no PHI in logs · P13 debug off, generic 500 · P14 rate limit (built-in or proposed slowapi) · P15 shorter expiry · P16 version bumps (proposed, not installable offline). Owner actions: rotate SECRET_KEY, purge logs containing PHI (KVKK), review uploads, backups.
