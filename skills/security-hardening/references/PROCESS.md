# Process: coverage ledger, hunting waves, critic, independent verification

This file is the operating manual for Phases 3–5 and 8 of SKILL.md. Read it before seeding the ledger.

The parent agent (you) coordinates the run and is the **only writer** of run files (`findings.json`, `coverage-ledger.json`, `REPORT.md`, `run-metadata.json`). Sub-agents read source and return structured JSON in their final message; they never write run files, never edit the target, and never see each other's reasoning unless this file says so.

## Profiles

Pick from the user's words ("hızlı bak" → quick, "derinlemesine" / "her şeyi" / regulated data / pre-launch of a payment or health app → deep), otherwise propose one from the inventory size and stakes. Default `standard`. A request for a comprehensive review, an audit (SOC 2, ISO, customer due diligence) or a pre-launch check is never `quick`. Record it in `run.profile`.

| | quick | standard (default) | deep |
|---|---|---|---|
| Ledger units | control × surface group (one unit per router/module per control) | control × endpoint group; per endpoint for C02, C10, C11, C21, C22 | control × endpoint (every entry point), × subsystem for components |
| Hunting waves | exactly 1 | repeat until a critic pass is clean | repeat until clean, then one extra independent pass over `prior_covered_same_source` and high-risk units |
| Hunters | the parent may hunt itself; 1–3 agents otherwise | one agent per control group (reference file) per wave, more for large targets | one agent per control group per subsystem |
| Critic | one final pass | after every wave + a final clean pass | after every wave + a final clean pass |
| Candidate verification | one fresh verifier per candidate | one fresh verifier per candidate | one fresh verifier per candidate |
| Final record verification | the candidate verifier's verdict is final | fresh agent re-checks every critical/high record against source | fresh agent re-checks every record |
| Fix verification (harden) | regression test or parent re-check | critical/high: regression test or fresh agent | every fix: regression test and fresh agent |

Profiles change breadth and redundancy, never the evidence bar. They never relax the source/local-only boundary, the sandbox rule, schema validation, or independent verification of critical/high findings in standard and deep.

Always try to start real sub-agents first (Task/Agent tool or the platform's equivalent). If the platform cannot start them — the tool is missing or the call is refused — run the same steps sequentially yourself, mark `verification.method: "parent"`, and say in `run.limitations` that verification was not independent. Do not pretend otherwise.

Model choice (when the platform lets you choose per agent): hunters and verifiers work well on a fast, cheaper model with this skill's references; keep the strongest model for the parent's triage, severity calls and the critic.

## Budget

When the user sets a budget (or you propose one for a large target), record `run.budget` as the maximum number of agent invocations (hunters + critics + verifiers). Before wave 1:

1. Estimate: units → hunters, expected candidates (≈ signals triaged as plausible) → verifiers, critics per profile.
2. **Reserve first**: the critic passes the profile requires and the verification reserve (≈ 1 verifier per expected candidate, at least 30 % of the remaining budget). Hunters spend only what is left.
3. If the budget cannot fund one wave plus its critic plus verification, launch nothing: tell the user what it can fund and propose a narrower scope or the quick profile.
4. If candidates outgrow the verification reserve: stop hunting, verify in severity order, set `run_status: "incomplete"` with `incomplete_reason: "validation_budget_exhausted"`, and list unverified candidates as ledger units in `candidate` status. Never put an unverified candidate into `findings` of a complete run.

Never exceed a user-set budget silently. Record actual counts in `run.agents`.

## Prior runs

Look for earlier runs in `<target>/.security-hardening/run-*/` (and any path the user names). For each compatible `findings.json` / `coverage-ledger.json` (schema 2.0; for 1.0 reports use titles, controls and locations as a weaker match):

1. Compare the relevant current source with each prior record. A prior commit hash alone does not prove a path is unchanged — look at the file.
2. Prior finding, source unchanged, root cause still present → carry it: seed a `planned` unit with `added_by: "prior-run"`, give it to a verifier (not to hunters — keep it off the hunters' list so it does not anchor them), and report it with `delta: "still-open"`.
3. Prior finding, relevant source changed → seed a revalidation unit; the finding is reported only if current verification establishes it (`delta: "still-open"` or `"changed"`), otherwise it goes to `fixed_since_prior` with evidence that the root cause is gone.
4. Prior `fixed` finding that is present again → `delta: "reopened"`.
5. Prior `rejected_candidates`: suppress only the **same claim on unchanged source**; the unit is still covered this run.
6. Prior `deferred`, `blocked`, `out-of-scope`, `needs_verification` items are current work, not settled.
7. A prior quick or scoped run contributes only what it recorded — never an implied "the rest was fine".

List the compared files in `run.prior_runs`. If none exist, say so in the coverage section.

## Phase 3 — Seed the coverage ledger

From `inventory.json` (entry points, components, config, `applicability`) build `coverage-ledger.json`:

- **Every control gets an applicability decision.** Inventory hints are a start; confirm with the source. Not applicable → control status `not-applicable` with the reason, no units.
- **Endpoint-scoped controls** (C02, C03, C06, C10, C11, C21, C22, C23, C24, C25, C29 where input reaches a sink): units per endpoint group (standard) or per endpoint (deep). State-changing and data-returning endpoints first.
- **Configuration controls** (C07, C08, C09, C15, C31, C32): one unit per config source (framework config, middleware, proxy config, IaC module, Dockerfile).
- **Repository controls** (C12, C17, C19, C20, C33): one unit each (`kind: repository | dependency-set | pipeline`), plus git history for C12 when `scan.mjs --history` ran.
- **Component controls** (C27 GraphQL/WebSocket/gRPC/webhooks/queues, C28 each AI feature, C34 each mobile app, C35 each desktop app, C36 each native module): one unit per component.
- **C37**: one unit per distinctive feature (billing, invitations, exports, admin tools, integrations) — the place for risks no checklist names.
- Scoped runs (`run.scope_paths`): seed only in-scope surfaces; everything else is `out-of-scope` (never `covered`), and the report says it is partial.

Write the ledger before launching hunters. Update it after every agent result. Only the parent edits it.

## Phase 4 — Hunting waves

Group `planned` units by control group (the reference files) and assign them. Each hunter gets **only**: the target path, its units, the relevant inventory slice and signals, the reference file(s) and stack file(s) to read, the exclusion list (prior carried fingerprints and prior rejected claims on unchanged source), and the output contract. Mark the units `assigned` with the agent id.

### Hunter prompt template

```
You are a security hunter for a source-code assessment. Read-only: do not edit, create or delete files, do not run the
target's code, do not contact any network service.

Target: <absolute path>    Profile: <profile>    Wave: <n>
Your units (control × surface): <list of U-ids with control and surface>
Read first: <skill-dir>/references/controls/<file>.md (sections for your controls) and <skill-dir>/references/stacks/<stack>.md
Inventory slice: <entry points / components for these units>
Signals to triage (hints, not findings): <scan hits for these controls>
Do not re-report these (already handled elsewhere): <fingerprints>

For every unit: read the code paths, check presence AND correctness of the control, trace who can send the input,
which code handles it, what defense applies and what the result is. Check framework defaults before reporting.
Report a candidate only with a concrete attacker, a concrete path (file:line → file:line) and a concrete result.
Missing defenses count (kind "missing-control" or "hardening"), labelled honestly.

Return ONLY this JSON:
{ "units": [ { "id": "U-…", "outcome": "covered|blocked", "evidence": ["file:line what you checked"], "reason": "…if blocked" } ],
  "candidates": [ { "fingerprint": "<control>:<file-or-component>:<root-cause-slug>", "control": "C..", "related_controls": [],
      "title": "…", "kind": "vulnerability|missing-control|hardening", "attacker": "…", "locations": [{"path":"…","line":0}],
      "trace": "source → … → sink, with file:line", "result": "what the attacker gets", "proposed_severity": "…",
      "framework_defaults_checked": "…" } ],
  "new_surfaces": [ { "control": "C..", "surface": "…", "why": "found while reading, not in my units" } ] }
```

When results return: mark units `covered` (with evidence and owner) or `blocked`/`deferred` (with reason); add `new_surfaces` as `planned` units (`added_by: "hunter"`); give every candidate a ledger link (`candidate` status on its unit until verified). Merge candidates with the same root cause (same fingerprint) before verification.

### Critic prompt template

The critic sees the ledger, the inventory and the unit outcomes — **not** the candidates' reasoning.

```
You are the coverage critic for a security assessment. Read-only.
Target: <path>    Profile: <profile>
Ledger: <units with status, surface, evidence>
Inventory: <entry points, components, config files>

Find what was NOT examined: entry points or components in the source that no unit covers (look at the source tree yourself,
not only the inventory — dynamic routes, background jobs, queue consumers, CLI commands, admin scripts, webhooks, cron,
GraphQL resolvers, WebSocket handlers, AI tool definitions, mobile/desktop entry points); controls marked not-applicable
whose surface actually exists; units marked covered whose evidence does not show the control was actually checked;
attack classes the control references list that no unit touched for a surface where they apply.

Return ONLY: { "result": "clean|gaps", "add_units": [ { "control": "C..", "surface": "…", "kind": "…", "why": "…" } ],
  "reopen_units": [ { "id": "U-…", "why": "evidence too thin" } ] }
"clean" means you found nothing material — not that everything is secure.
```

Record each pass in `waves[]`. Gaps → add units (`added_by: "critic"`), reopen thin ones, run the next wave (standard/deep). Quick: one wave only; record the critic's additions as `deferred` with reason `quick profile: single wave`.

## Phase 5 — Independent verification

Every candidate goes to a **fresh** verifier that did not hunt it. The verifier gets the claim, not the hunter's reasoning: fingerprint, control, title, attacker, locations, claimed result. It must reach its own conclusion from source.

### Verifier prompt template

```
You are an independent verifier. Read-only. Your job is to try to REFUTE this security claim from the source code.
Target: <path>
Claim: <control> <title>. Attacker: <attacker>. Locations: <file:line list>. Claimed result: <result>.
Read <skill-dir>/references/controls/<file>.md (the control's false-positive traps) and the stack file.

Independently trace the path: entry point → middleware/guards → handler → sink. Look for what would make the claim false:
framework defaults, global middleware, upstream validation or authorization, unreachable/dead/test-only code,
configuration that disables the path, a type or schema that constrains the input, a deployment fact in the repo.

Return ONLY: { "verdict": "confirmed|rejected|needs-verification", "evidence": "your own trace with file:line",
  "corrected_locations": [...], "severity": "critical|high|medium|low|info", "severity_reason": "…",
  "attacker": "…", "missing_fact": "…only for needs-verification: the exact outside fact and how the owner can check it" }
```

Parent reconciliation:
- `confirmed` → finding with `verification: { status: "verified", method: "independent-agent" }`, `confidence: "confirmed"`. Use the verifier's corrected locations; when hunter and verifier disagree on severity, decide yourself from the evidence and write the reason in `notes`.
- `needs-verification` → finding with `confidence: "needs-verification"` (or `likely` when only one runtime fact is open), `verification.status: "verified"` (the boundary hypothesis was checked; the outside fact is the open part) and a `needs_verification` entry.
- `rejected` → `rejected_candidates` with the verifier's reason. Do not report it.
- Mark the ledger unit `covered` with the fingerprint.

**Final record verification** (standard: critical/high; deep: all) — after `findings.json` is drafted, give each record (title, evidence, impact, locations) to another fresh agent: "Does the source at these locations show exactly this? Return agree | correct: … | disagree: …". Fix drift before the report is written.

## Phase 8 — Fix verification (harden mode)

After each fix (see FIXING.md and SANDBOX.md):
- Regression test that fails on the old code and passes on the new one, run in the sandbox → `fix.verified_by: "test"`, `run_verified: true`.
- Otherwise (or additionally in deep) a fresh agent gets the original claim and the **new** code: "Is this root cause gone, and did the change open anything new on this path?" → `verified_by: "independent-agent"`.
- Re-run `scan.mjs`; re-check the unit.

## Terminal states

A run ends in exactly one of two states: (a) `findings.json`, `coverage-ledger.json` and `REPORT.md` are written and the validator passes with `--ledger` and `--report`; or (b) `run_status: "incomplete"` with the exact reason, the gap disclosed at the top of the report, and the validator passing for that state. Never stop mid-phase without one of these.

## Anti-patterns

1. Hunters that see each other's candidates (anchoring) or a verifier that sees the hunter's reasoning.
2. Marking a unit `covered` because a hunter was assigned to it, without evidence of what was read.
3. Reporting an unverified candidate as a finding in a complete run.
4. Treating a clean critic pass as proof of security.
5. Letting a prior run's `covered` stand in for this run's coverage.
6. Silent budget overrun or silently thinning verification to save cost.
7. Prose in REPORT.md that says more than `findings.json`.
