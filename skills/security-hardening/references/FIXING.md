# Fix protocol (harden mode)

The goal is not "make the scanner quiet". It is: every confirmed gap closed with a change the owner can review in a minute, nothing legitimate broken, and every remaining gap handed over with exact instructions.

## Before the first edit
1. Findings are validated (`validate-report.mjs` passes) and you know which ones you will fix. Fix confirmed and likely findings; do not "fix" a `needs-verification` item by guessing the infrastructure.
2. The working tree state is known (Phase 0). If the user has uncommitted changes in files you need to touch, tell them before editing those files.
3. Find how the project checks itself: `package.json` scripts (`test`, `lint`, `typecheck`, `build`), `pytest`/`tox`, `phpunit`/`pest`, `go test`, `cargo test`, `mvn test`/`gradle test`, `dotnet test`, `bundle exec rspec`, Makefile targets, CI workflow steps. Run them once **before** editing to get a baseline — then you can tell your failures from pre-existing ones. These run the project's own code, so they run **in the sandbox** (`sandbox.mjs run`, see [SANDBOX.md](SANDBOX.md)) or on the host only with the user's consent; record where they ran in `run.checks_before`.

## Order
1. Critical and high `vulnerability` findings (secrets → owner actions first, auth bypass, injection, IDOR, privilege escalation).
2. `missing-control` findings (rate limits, CSRF, validation, cookie flags, error handler, audit logging, CI permissions).
3. `hardening` findings (headers, version disclosure, pinning).
Within a level, fix the shared root cause once (a `requireUser` helper, a cookie options constant, a config module) rather than patching each call site differently.

## How to change code
- **Smallest effective change at the right layer.** Enforce the invariant on the server at the last decision point: ownership in the query, role check in the handler/guard, validation at the boundary. A UI change is never the fix.
- **Prefer what exists:** framework built-ins → libraries already in the dependency tree → the standard library for the job. Adding a dependency is acceptable when it is the established choice (`helmet`, `express-rate-limit`, `zod`, `bcrypt`/`argon2`, `file-type`, `isomorphic-dompurify`, `django-csp`). Use the project's package manager and lockfile (`npm install pkg`, `pnpm add pkg`, `poetry add pkg`, `composer require vendor/pkg`). If installing is not possible (no network, user declined), still write the code against the library's documented API, add it to the manifest, and mark the finding `fix.status: "proposed"` with "dependency not installed" — never claim it was verified.
- **When dependencies cannot be installed** (no network, no `node_modules`, user declined): a fix you can verify beats a fix you cannot. Prefer the platform's built-ins when they do the job properly — `crypto.scrypt` for passwords, `crypto.randomBytes` for tokens, a small header middleware instead of `helmet`, a small in-memory limiter for a single-instance app — and say in the report which standard library you would switch to once installs are possible (and why: e.g. a shared-store rate limiter for multi-instance deployments). Do not hand-roll anything subtle where a mistake is likely and a built-in does not exist (HTML sanitization, multipart parsing, JWT verification): add the standard library to the manifest and mark the finding `proposed`.
- **Match the codebase:** language (TS vs JS), module style (ESM vs CJS), formatting, error-response shape, naming, existing helper locations. A fix that looks foreign gets reverted.
- **Configuration through env with safe defaults:** allowlists (`CORS_ORIGINS`), limits, feature switches — documented in `.env.example`. Secrets have no default at all (fail closed at startup).
- **Keep compatibility where users depend on it:**
  - Password hash migration: verify the legacy hash at login, then upgrade to the new hash. Never break existing logins.
  - JWT changes (adding `exp`, pinning algorithms) invalidate nothing that was valid and correct; changing the secret logs everyone out — that is part of secret rotation (owner action).
  - Requiring auth on a previously public endpoint: confirm from the code (callers, frontend usage) that it was not public by design; if unsure, ask or mark `proposed`.
- **Do not weaken anything else:** no disabling tests, lint rules, type checks or other security controls to make a fix pass; no broad `try/catch` that hides errors.
- **No drive-by refactors.** Unrelated improvements go in the report as suggestions.

## Behavior-sensitive fixes (apply in safe form, flag as owner decision)
| Fix | Safe form you apply | Owner decision |
|---|---|---|
| CSP | `Content-Security-Policy-Report-Only` with a policy derived from the app's actual sources | switch to enforcing after reviewing reports |
| CORS allowlist | read from `CORS_ORIGINS`; include origins you can see in the code/config; document | confirm the production origin list |
| Rate-limit thresholds | conservative defaults on auth (e.g., 10 / 15 min per IP+account) via env | tune for real traffic; shared store for multi-instance |
| SameSite=Strict | use `Lax` | `Strict` if no cross-site navigation login flows |
| HSTS preload | `max-age=31536000; includeSubDomains` without `preload` | preload submission |
| Session lifetime reduction | moderate value via env | final policy |
| Upload type allowlist | the types the UI/code evidently uses | widen if needed |
| Session revocation on password change / role change (C21) | revoke other sessions, keep the current one | whether to force re-login everywhere |
| Tenant scoping (C30) | add the tenant predicate / global scope; admin cross-tenant paths keep working through an explicit, audited escape hatch | which roles may cross tenants |
| AI tool confirmation (C28) | side-effect tools (send, pay, delete, share) require a confirmation step; read-only tools unchanged; tools run with the requesting user's permissions | which actions may run without confirmation |
| Outbound URL allowlist (C23) | block private/link-local/metadata ranges and non-http(s) schemes; allowlist from env if the feature needs only known hosts | the production host list |
| Electron hardening (C35) | `contextIsolation: true`, `sandbox: true`, `nodeIntegration: false`, narrow preload API | features that relied on Node in the renderer |
| Dependency pinning (C33) | lockfile + `npm ci` / `--frozen-lockfile` in CI, actions pinned to SHAs with the tag as a comment | update cadence (Renovate/Dependabot) |

## Owner actions (never do these yourself; write exact steps)
- Rotate / revoke exposed secrets at each provider; review provider logs for misuse.
- Rewrite git history to purge secrets or dumps (`git filter-repo`), force-push, and coordinate re-clones.
- Anything in cloud consoles, CDN/WAF, DNS, hosting platform, managed database settings (TLS enforcement, users/roles, public access, backups/PITR), GitHub settings (branch protection, secret scanning, required reviews, environment protection rules).
- Running migrations or IaC (`terraform apply`) against real environments.
- Deleting data, users, or backups.
Each owner action in the report states: what, why (finding ID), where (console path / command), and how to verify it was done.

## Tests
- If a test framework exists, add one regression test per fixed `vulnerability` (high/critical at least): the attack request now fails (403/404/400/429) and the legitimate request still works. Use the project's existing test helpers and fixtures; do not introduce a new test framework.
- If none exists, write a short manual verification note per fix in `fix.verification` (exact request or steps) instead of adding a framework. Mention in the report that automated regression tests are missing. A zero-dependency runner that ships with the platform (`node --test`, Python `unittest`) is not a "new framework" — using it is fine when the project already points at it (e.g. `"test": "node --test"`).
- When the framework cannot be imported in the environment (Python projects without a virtualenv, Java/.NET without a build), put the security decision itself into a small framework-free function or module — `is_allowed_origin(origin)`, `safe_upload_name(user_id, content)`, `parse_sort(param)`, `can_invite(inviter_role, role)` — call it from the handler, and unit-test that function with the standard library runner. The handler stays thin and the invariant is tested even when the app cannot start. Also write the integration tests the owner should run later, and say they did not run.
- If dependencies are not installed (Node), handler-level tests may replace the missing modules with minimal stubs (a fake `Router`, a fake `pool.query` that records SQL and params). That proves the handler logic — the bound parameters, the ownership clause, the 403/404 paths — but not the library integration. Keep stubs in one helper file under the test directory and state this limitation in `fix.verification` and in the report, with the end-to-end check the owner should run after installing.

## Verification after fixing
1. Re-run the baseline checks (tests, typecheck, lint, build) in the same place as the baseline (sandbox or consented host run). New failures caused by your changes must be fixed or the change reverted. Pre-existing failures are reported, not hidden. Set `fix.run_verified` to true only when they actually ran after the fix.
2. Independent fix verification (PROCESS.md, Phase 8): critical/high fixes in standard and deep profiles need a regression test (`fix.verified_by: "test"`) or a fresh agent that re-checks the original claim against the new code (`"independent-agent"`); deep profile: every fix.
3. For files you changed, a syntax/type check at minimum: `node --check file.js`, `npx tsc --noEmit` (if TypeScript and dependencies are installed), `python -m py_compile`, `php -l`.
4. Re-run `scan.mjs`; the fixed signals should disappear or be clearly safe now.
5. Re-run dependency audit after upgrades.
6. Record in each finding: `fix.status`, `fix.files`, `fix.summary`, `fix.verification` (what ran and its result).
   - `fixed` — the change is made **and** something executed against it: tests, a unit test of the extracted decision function, a compile/type check plus a re-scan showing the signal is gone, or a reproduced request. Write exactly which of these ran; "tests written but not run" must be stated as such.
   - `proposed` — the change is not made, only partly made (e.g. token lifetime shortened but no revocation), or made in a file that could not be checked at all (a dependency bump that could not be installed).
   - In the report, distinguish "fixed and tested" from "fixed, statically verified only" when the stack could not run.

## Commits
`git rm --cached <file>` (to stop tracking a committed `.env`) stages a deletion even when you commit nothing. Say so in the report and the final message ("`.env` is staged for removal from the index; the file is still on disk; commit it together with the other changes").

Only when the user asked for commits. Then: work on a branch (`security-hardening/<date>`), one commit per control or tightly related group, message `fix(security): C04 parameterize order search query` with the finding IDs in the body. Never push, force-push or open PRs unless asked.
