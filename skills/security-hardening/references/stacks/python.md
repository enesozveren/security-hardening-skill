# Python web: Django, FastAPI, Flask

## Django
**Defaults that protect you** (verify they are not disabled): `CsrfViewMiddleware`, template autoescaping, ORM parameterization, PBKDF2 password hashing (argon2 if `Argon2PasswordHasher` first), `SecurityMiddleware`, `XFrameOptionsMiddleware`, session cookies HttpOnly.

**Production settings to check** (`settings.py` / `settings/production.py`, values from env):
```python
DEBUG = False                         # never True in prod; default to False when env missing
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]   # no default
ALLOWED_HOSTS = [...]                 # not ['*']
SECURE_SSL_REDIRECT = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")   # only behind a proxy that sets it
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SESSION_COOKIE_SAMESITE = "Lax"
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"
X_FRAME_OPTIONS = "DENY"
```
`python manage.py check --deploy` lists most of these — run it if the project's environment is available.

**Sinks**: `@csrf_exempt`, `mark_safe`, `|safe`, `{% autoescape off %}`, `format_html` misuse, `raw()`/`extra()`/`RawSQL`/`cursor.execute(f"...")`, DRF `fields = '__all__'` on writable serializers (mass assignment), viewsets without `permission_classes` (DRF default is `AllowAny` unless `DEFAULT_PERMISSION_CLASSES` is set!), `get_object_or_404(Model, pk=pk)` without owner filter (IDOR), `FileField` without validators, `CORS_ALLOW_ALL_ORIGINS = True` with `CORS_ALLOW_CREDENTIALS = True`.

**Rate limiting**: DRF `DEFAULT_THROTTLE_CLASSES`/`throttle_classes`, `django-ratelimit`, `django-axes` (login lockout).

## FastAPI
No built-in headers, CORS (only via `CORSMiddleware`), CSRF, or rate limits. Pydantic validates typed parameters; `Request.json()` reads are unvalidated.
- Auth via dependencies: `Depends(get_current_user)` on each router or at `APIRouter(dependencies=[...])`. Check every router includes it.
- `CORSMiddleware(allow_origins=["*"], allow_credentials=True)` — Starlette reflects the request origin in that combination → **high**.
- Response models (`response_model=UserOut`) prevent over-exposure; returning ORM objects directly may leak fields.
- Rate limiting: `slowapi`, `fastapi-limiter`.
- Error handling: custom `exception_handler(Exception)` returning generic 500; `debug=True` on `FastAPI()` shows tracebacks.
- Security headers via a small middleware or `secure` package.

### FastAPI / Starlette pitfalls
- `FastAPI(debug=True)`: Starlette's `ServerErrorMiddleware` then returns its own traceback page for unhandled errors and **bypasses** a custom `exception_handler(Exception)`. Fix both: debug from env (default off) and a generic 500 handler.
- `app.mount("/static", StaticFiles(directory="static"))` serves everything in that directory without authentication — uploads written below it are public.
- `@router.post("")` (empty path) is easy to miss when reading routes; include the router `prefix` from `include_router` when building the endpoint list.
- Request bodies typed as `dict` / `Any` are unvalidated; a pydantic model with `model_config = ConfigDict(extra="forbid")` (or the default `ignore`) is the allowlist.
- SQLAlchemy: `create_engine(..., hide_parameters=True)` keeps bound values (PII) out of exception messages and logs. `text("... :id")` with a params dict is parameterized; `text(f"...")` is not.
- PyJWT/python-jose `jwt.decode(token, key, algorithms=[...])` verifies the signature; it is unsafe only with `options={"verify_signature": False}` or without `algorithms`.
- In-process rate limiters count per worker; `uvicorn --workers N` or several hosts need a shared store (Redis via `slowapi` / `fastapi-limiter`) or the proxy's `limit_req`.
- Behind nginx, client IPs come from `X-Forwarded-For` only when uvicorn runs with `--proxy-headers --forwarded-allow-ips=<proxy ip>`; `*` trusts every client.

## Flask
- `app.run(debug=True)` or `FLASK_DEBUG=1` in production → Werkzeug debugger → **critical** (RCE with PIN bypass history).
- `SECRET_KEY` from env, no default; `SESSION_COOKIE_SECURE/HTTPONLY/SAMESITE`.
- CSRF: Flask-WTF `CSRFProtect`; headers: Flask-Talisman; rate limit: Flask-Limiter; CORS: Flask-CORS (`supports_credentials=True` with `origins="*"` reflects).
- `render_template_string(user_input)` → SSTI (code execution), `Markup(user)` → XSS.

## Common Python sinks
`subprocess.*(..., shell=True)`, `os.system`, `pickle.loads`, `yaml.load` (use `safe_load`), `eval/exec`, `requests.get(user_url)` (SSRF), `requests(..., verify=False)`, `open(os.path.join(base, user))` without `realpath` prefix check, `hashlib.md5/sha1/sha256(password)`, `random.*` for tokens (use `secrets`).

## Fix snippets
```python
# tokens
import secrets; token = secrets.token_urlsafe(32)
# password hashing (argon2-cffi)
from argon2 import PasswordHasher; ph = PasswordHasher(); h = ph.hash(pw); ph.verify(h, pw)
# constant-time compare
import hmac; hmac.compare_digest(a, b)
# DRF default deny
REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
                  "DEFAULT_THROTTLE_CLASSES": ["rest_framework.throttling.UserRateThrottle", "rest_framework.throttling.AnonRateThrottle"],
                  "DEFAULT_THROTTLE_RATES": {"user": "1000/day", "anon": "100/day"}}
# ownership
order = get_object_or_404(Order, pk=pk, owner=request.user)
```
Dependency audit: `pip-audit` (PyPA). Lockfiles: `poetry.lock`, `uv.lock`, `requirements.txt` with pinned `==` versions and ideally hashes.
