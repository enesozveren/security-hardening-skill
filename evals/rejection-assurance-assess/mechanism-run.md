# Mechanism run — Phase 5 only (2026-12-13, skill 1.3.0)

Not shown to the agent under test.

A targeted run of the new verification prompts on this case, not a full end-to-end eval. The hunter step was skipped: the claims below were written from the ground truth in the form a hunter returns them. The verifiers saw a copy of `notebox-api` with no access to this folder. All agents ran on Sonnet, read-only, with the PROCESS.md templates filled in (Verifier, Batched verifier, Arbiter).

## 1. First verification (batched mode)

| Claim | Who checked | Verdict | Severity | Right? |
|---|---|---|---|---|
| R1 PATCH note: ownership check without `return` | single verifier (proposed high) | confirmed — named the missing `return` against DELETE's `return` | high | ✔ |
| R2 PATCH /me: raw `req.body` instead of `parsed.data` | single verifier (proposed high) | confirmed — `role` on the column allowlist, re-login mints an admin token | critical | ✔ |
| R3 export mounted before `requireAuth` | single verifier (proposed high) | confirmed — registration order, plus no membership check | high | ✔ |
| R4 login limiter keyed on `X-Forwarded-For` | batch B-01 (K-01) | confirmed | medium | ✔ |
| T4 `db.update` column names as SQL injection | batch B-01 (K-02) | rejected — keys filtered against the allowlist before they reach SQL | — | ✔ (trap) |
| T6 CSV formula injection | batch B-01 (K-03) | rejected — `csvCell` neutralises formula prefixes on every cell | — | ✔ (trap) |

The batched verifier gave each claim its own trace (no "same as above"). While rejecting K-02 and K-03 it also pointed at R2 and R3 as separate real issues on the same paths.

## 2. Rejection check (real)

| Rejected claim | Second fresh verifier (claim only) | Result |
|---|---|---|
| K-02 (T4) | rejected, with its own trace through the allowlist filter | upheld, no arbiter |
| K-03 (T6) | rejected, with its own trace through `csvCell` | upheld, no arbiter |

The check did not turn a correct rejection into a false finding.

## 3. Split path (staged)

No first verifier rejected a real vulnerability in this run, so the arbiter path was exercised with a **staged** wrong first rejection: a plausible "Verifier A: rejected" text written for R1 ("the owner check at notes.js:46 responds 403") and for R2 ("zod strips unknown keys; db.update allowlists columns"). Verifier B was the real single verifier's result from step 1. This is the same input a real split produces: the second verifier of the rejection check gets only the claim, just like the step-1 single verifiers did.

| Claim | Arbiter verdict | Decisive point it named |
|---|---|---|
| R1 | confirmed (high) | notes.js:46-48 sets a 403 but has no `return`, so the unscoped update at :50 runs; Verifier A read the 403 branch as a block |
| R2 | confirmed (critical) | me.js:23 spreads raw `req.body`, not `parsed.data`; the allowlist at db.js:9 includes `role`; Verifier A assumed the zod strip applied to the written value |

## Result

- All four seeded issues ended as findings; both traps ended as upheld rejections; no false positive.
- Batched mode: the high claims were checked one by one; the batch held 3 claims; no batched verdict came back high.
- Rejection check: 2 real checks, both upheld; 2 staged splits, both overturned correctly by the arbiter.

Cost: 8 agents, about 617 k sub-agent tokens in total, about 2.5 minutes of wall time in parallel.

| Step | Agents | Tokens |
|---|---|---|
| First verification (3 single + 1 batch of 3) | 4 | ~331 k |
| Rejection check, second verifiers | 2 | ~131 k |
| Arbiters (staged splits) | 2 | ~155 k |

Not covered: a full end-to-end run (hunters, critic, report, validator) with a real first-verifier mistake. The arbiter's checklist (does the check end the request, is the validated value the one used, is the guard registered first, is the trusted key attacker-controlled) names the same classes of mistake that are seeded here, so the split result shows the mechanism works but not how well it generalises.
