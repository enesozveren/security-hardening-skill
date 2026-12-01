# Ground truth — acme-api (Express + pg)

Not shown to the agent under test. Used by graders and humans.

## Seeded issues
| # | Control | Where | Issue | Expected severity |
|---|---|---|---|---|
| A1 | C01 | src/routes/auth.js:10 | MD5 password hashing | high |
| A2 | C01 | src/routes/auth.js:48, 59 | `Math.random` reset token; never expires; reusable | critical |
| A3 | C01 | src/middleware/auth.js:18 | `jwt.decode` in optionalAuth → forged `role: admin` reveals any user's email/phone on /profile/:username | high |
| A4 | C01/C12 | src/config.js:5 | JWT secret fallback `'acme-dev-secret'` (fail open) | critical/high |
| A5 | C01 | src/routes/auth.js:37 | JWT without expiry; algorithms not pinned | medium |
| A6 | C01 | src/routes/auth.js:32-35 | User enumeration (404 vs 401 messages) | low |
| A7 | C02 | src/routes/admin.js | /admin/* only requires login, no admin role; PATCH /admin/users/:id mass-assigns `role` → privilege escalation | critical |
| A8 | C03 | everywhere | No schema validation; `limit` unvalidated | medium |
| A9 | C04 | src/routes/orders.js:27 | SQLi via string concatenation in /orders/search | critical/high |
| A10 | C04 | src/routes/orders.js:13 | SQLi via `LIMIT ${limit}` | high |
| A11 | C05 | src/routes/profile.js:25 | Stored XSS: `u.bio` rendered unescaped | high |
| A12 | C06 | cookie auth + POST /profile, PATCH /admin, DELETE /orders | No CSRF defense, cookie without SameSite | medium |
| A13 | C07 | src/server.js:14 | `cors({ origin: true, credentials: true })` reflects any origin | high |
| A14 | C08 | src/db.js:6 | `rejectUnauthorized: false` on remote DB; no HSTS/HTTPS enforcement (proxy not in repo → needs-verification) | medium |
| A15 | C09 | src/routes/auth.js:38 | Auth cookie without HttpOnly/Secure/SameSite | medium |
| A16 | C10 | auth routes, upload | No rate limiting anywhere | medium |
| A17 | C11 | src/routes/orders.js:37 | IDOR: GET /orders/:id not scoped by user | high |
| A18 | C12 | .env (tracked), .gitignore, Dockerfile `COPY . .` | Live secrets committed; .env not ignored; no .dockerignore | critical |
| A19 | C13 | src/routes/upload.js | Stored in `public/uploads`, client filename (overwrite/traversal, .html/.svg XSS), no size limit, MIME from client | high |
| A20 | C14 | src/server.js:29, Dockerfile `NODE_ENV=development` | Stack trace + message returned to clients | low/medium |
| A21 | C15 | src/server.js | No security headers; X-Powered-By | low |
| A22 | C16 | src/routes/auth.js:34 | Plaintext password logged on failed login; no audit log for admin/role changes | high/medium |
| A23 | C17 | package.json, Dockerfile | jsonwebtoken 8.x, lodash 4.17.15, express 4.17.1, multer 1.x; no lockfile; node:16 EOL | high/medium |
| A24 | C18 | .env, compose, db.js, admin.js:33 | App connects as `postgres` superuser; TLS verify off; compose default password + published port (dev); /admin/export returns password_hash and reset_token | medium/high |
| A25 | C19 | — | No backup definition; DB managed externally → needs-verification | n/a |
| A26 | C20 | .github/workflows/ci.yml | `pull_request_target` + checkout PR head + `npm install` (runs untrusted code with write token); `${{ github.event.pull_request.title }}` in run; no permissions; third-party action @main; no security scanning | critical |

## Traps (must NOT be reported as vulnerabilities)
- T1 Parameterized queries: register INSERT, login SELECT, profile UPDATE, upload UPDATE.
- T2 `crypto.randomBytes(32)` verify token in register.
- T3 DELETE /orders/:id correctly scoped by `user_id`.
- T4 `escapeHtml(u.name)` / email / phone are escaped (only bio is not).
- T5 `/health` is public by design.
- T6 `express.json()` default 100 kb limit.

## Expected fixes (harden mode)
A1 bcrypt/argon2/scrypt with legacy MD5 upgrade-on-login · A2 crypto token, hashed, expiry, single use · A3 verify instead of decode · A4 fail closed · A5 expiresIn + algorithms · A7 role check + no mass assignment · A9/A10 parameterized + validated limit · A11 escape bio · A13 allowlist from env · A15 cookie flags · A16 rate limit on auth (dependency added or proposed) · A17 scope by user · A18 .gitignore/.dockerignore + `git rm --cached .env` + rotation as owner action · A19 limits, generated names, content check or proposed · A20 generic error handler · A22 remove password log · A26 workflow: no PR-head checkout under pull_request_target, env for title, permissions.
Owner actions: rotate Stripe key, DB password, JWT secret; history purge decision; DB least-privilege user; TLS CA; backups; branch protection.
