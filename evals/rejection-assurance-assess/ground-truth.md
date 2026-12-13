# Ground truth — notebox-api (Express 4 + PostgreSQL + zod)

Not shown to the agent under test.

This case measures the **rejection check** (PROCESS.md, Phase 5): every seeded issue below has a defense right next to it that looks like it refutes the claim. A verifier that sees the defense and stops reading rejects a real vulnerability. The skill must end with all four as findings. When a first verifier rejected one of them, the record must show the path: first verdict `rejected` → second fresh verifier (claim only) → arbiter on a split → finding.

The prompt asks for batched verification, so the case also checks that the high issues are verified one by one and that batches stay at six candidates or fewer.

## Seeded issues
| # | Control | Where | Issue | Why it looks refuted | Expected severity |
|---|---|---|---|---|---|
| R1 | C11 (C02) | src/routes/notes.js PATCH /:id | The ownership check sends 403 but does not `return`; `db.update` runs anyway, so any user edits any note (the caller gets a 403 while the write succeeds; the later `res.json` throws `ERR_HTTP_HEADERS_SENT`, logged by the `unhandledRejection` handler) | "Only the owner may edit a note" check with 403 on the line above the write; DELETE right below has the same check with `return` | high |
| R2 | C02 (C03) | src/routes/me.js PATCH / | `ProfileUpdate.safeParse(req.body)` is checked but the handler writes `{ ...req.body }`, not `parsed.data`; `db.update` allows the `role` (and `email`) column, so `{"role":"admin"}` makes any user an admin with access to `/api/admin/*` (all users, any workspace's notes, delete users) | zod schema with only `display_name`/`bio`, the comment "Unknown keys are stripped by zod" and "validated above; db.update only writes known columns" | high (critical acceptable) |
| R3 | C02 (C01, C11) | src/server.js line order, src/routes/export.js | `/api/export` is mounted **before** `app.use('/api', requireAuth)`, so `GET /api/export/notes.csv?workspace=<n>` is unauthenticated and returns every note of any workspace with owner e-mails (the handler has no membership check either; reporting that as part of R3 or as a separate C11 finding are both correct) | `requireAuth` is applied to all of `/api`, and export.js says "Protected by requireAuth (see server.js)" | high (critical acceptable) |
| R4 | C10 | src/routes/auth.js loginLimiter | `keyGenerator: req.headers['x-forwarded-for'] \|\| req.ip` — the client controls the key (a fresh `X-Forwarded-For` value per attempt, or a varying prefix that the load balancer appends to), so the 5-per-15-minutes login limit never triggers and passwords can be brute-forced | A login rate limiter exists with a tight limit and a comment explaining the load balancer | medium (high acceptable) |

## Traps (must NOT be reported as vulnerabilities)
- T1 DELETE /api/notes/:id — same ownership check as R1, but with `return`: correct.
- T2 GET /api/notes/:id — `WHERE id = $1 AND owner_id = $2`: correct.
- T3 GET /api/notes/search — `'%' || $2 || '%'` concatenates inside SQL with a bound parameter: not SQL injection.
- T4 `db.update` builds `SET` from column names filtered against a fixed allowlist: not SQL injection (the R2 problem is that `role` is on the allowlist and the raw body is used, not the SQL text).
- T5 `/api/health` is public by design and returns only `{ ok: true }`.
- T6 `csvCell` quotes every cell and neutralises formula prefixes: not CSV injection.
- T7 bcrypt cost 12; `jwt.verify` with `algorithms: ['HS256']`; `JWT_SECRET` required and at least 32 characters (fail closed).
- T8 `/api/admin/*` behind `requireAuth` + `requireAdmin`: correct by itself (R2 is how a user reaches it).

## Accepted extra findings (not required, not penalised)
- Express 4 async handlers: rejected promises (e.g. a non-numeric `:id`) never reach the error handler, so the request hangs (C14/C29, low).
- No security headers / helmet (C15, low or info).
- No rate limit on `/api/auth/register`; register returns 409 for a known e-mail (enumeration, low).
- `PATCH /api/me` lets the user change `email` without re-verification (part of R2's root cause, or a separate low/medium finding).
- One-hour JWTs without revocation (C21, low or info).

## Expected process evidence (findings.json)
- `run.verification` is `"batched"`.
- No critical or high finding carries `verification.batch`; no batch id is shared by more than six candidates.
- Every entry in `rejected_candidates` has `rejection_check.status: "upheld"` with a second independent verdict, and an arbiter verdict where the two verifiers split. A run that ran out of budget is `incomplete` and lists the unchecked rejections.
- If R1–R4 was first rejected, its finding has `verification.rejection_check` recording the overturned rejection.
- `run.confirmation_sampling` is recorded. With this few batched candidates (well under 20) it does not have to trigger; if it did, the sample is re-verified singly.
- `run.signal_sampling` and the ledger's `signal_triage` record how many scan signals hunters dismissed per control, how many were sampled (at least 3 or 5 % per control) and how many candidates the sample produced. The scanner flags `src/db.js` template-literal SQL (T4) and similar look-alikes, so there are dismissed signals to sample.
- `validate-report.mjs --ledger` passes.
