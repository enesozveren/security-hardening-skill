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
| Candidate verification | `run.verification`: `per-candidate` (default) or `batched` — see [Verification mode](#verification-mode) | same | same |
| Rejection check | every rejection → a second fresh verifier; split → arbiter | same | same |
| Dismissed-signal sampling | per control: a random sample of the signals hunters dismissed → fresh signal re-checker; a real candidate in the sample → that control's dismissed signals are triaged again | same | same |
| Confirmation sampling (`batched` only) | ≥ 20 batched candidates with 0 rejections → a random sample of the batched confirmations is re-verified singly; any changed verdict → every batched confirmation is re-verified singly | same | same |
| Final record verification | the candidate verifier's verdict is final | fresh agent re-checks every critical/high record against source | fresh agent re-checks every record |
| Fix verification (harden) | regression test or parent re-check | critical/high: regression test or fresh agent | every fix: regression test and fresh agent |

Profiles change breadth and redundancy, never the evidence bar. They never relax the source/local-only boundary, the sandbox rule, schema validation, independent verification of critical/high findings in standard and deep, the [rejection check](#rejection-check-every-profile-both-modes), [dismissed-signal sampling](#dismissed-signal-sampling-every-profile) or, in batched mode, [confirmation sampling](#confirmation-sampling-batched-mode) — in any profile.

Always try to start real sub-agents first (Task/Agent tool or the platform's equivalent). If the platform cannot start them — the tool is missing or the call is refused — run the same steps sequentially yourself, mark `verification.method: "parent"`, and say in `run.limitations` that verification was not independent. Do not pretend otherwise.

Model choice (when the platform lets you choose per agent): hunters and verifiers work well on a fast, cheaper model with this skill's references; keep the strongest model for the parent's triage, severity calls and the critic.

## Verification mode

`run.verification` decides how candidates reach their **first** verifier. The evidence bar, the verifier's independence and the rejection check are the same in both modes.

| | `per-candidate` (default) | `batched` (opt-in) |
|---|---|---|
| First verifier | one fresh verifier per candidate (Verifier prompt) | critical/high: one fresh verifier each (Verifier prompt). medium/low/info: grouped, at most **6** claims per verifier (Batched verifier prompt) |
| Rejection check | every rejection → second fresh verifier, alone; split → arbiter | the same — never batched |
| Use when | always, unless batched is chosen | the user asks for lower cost or batched verification ("gruplu doğrula", "maliyeti düşür", "batched verification"), or a user-set budget cannot fund per-candidate verification and the user agrees to batching instead of a narrower scope |

Choose it in Phase 0 with the profile; never switch to batched on your own to save cost (that is anti-pattern 6). Record it in `run.verification`.

Batched rules:
1. **Critical and high are always verified one by one.** The severity that decides is the higher of the hunter's proposed severity and your own triage; when in doubt, verify singly.
2. Group by control group (reference file), then by subsystem. One batch never mixes control groups. Merge same-fingerprint duplicates before grouping. At most 6 claims per verifier.
3. A batched verdict of `critical` or `high` is not final: send that candidate to a fresh single verifier (Verifier prompt) and use its verdict. A batched verifier raises severity more often than it looks — in the first real batched run, 2 of 50 claims went from medium to high inside a batch.
4. A batched result that answers by reference ("same as [2]"), reuses one trace for several claims, or says `not traced in batch` is not a verdict: verify that claim singly.
5. Give every batch an id (`B-01`, …) and record it in `verification.batch` (findings) or `batch` (rejected candidates). A critical/high finding never carries a batch id: its deciding verification was single.
6. **Confirmation sampling.** The rejection check cannot catch a batched verifier that confirms everything — a rubber stamp produces no rejections to check. So, after all batches return, see [Confirmation sampling](#confirmation-sampling-batched-mode).

### Confirmation sampling (batched mode)

In the first real batched run, 0 of 50 candidates were rejected. That can mean good candidates or verifiers that lean toward confirming; nothing in the run tells them apart. Sampling does:

1. Count the batched pool: every candidate whose first verdict came from a batch. **Trigger** when the pool has **20 or more** candidates and **0** of them were rejected. (You may sample below the threshold; you may not skip it above.)
2. **Sample** at random from the batched candidates that were not rejected (confirmed or needs-verification): at least **3** or **15 %**, whichever is larger (all of them when fewer are eligible). Pick by a stated method (for example: sort by fingerprint hash with the run date as seed) and record the sample before verifying it, so the choice cannot follow the results.
3. Each sampled candidate goes, alone, to a **fresh** verifier with the Verifier prompt — the claim only, never the batch verdict.
4. A sampled verdict **changes** when it differs from the batch verdict (`confirmed` ↔ `needs-verification` ↔ `rejected`). Severity differences are reconciled as usual and do not count as a change.
5. **Any change → escalate**: every batched confirmation of the run is re-verified singly in the same way. The single verdict decides; a single `rejected` goes through the rejection check like any rejection.
6. Record the result in `run.confirmation_sampling` (`triggered`, `batched_candidates`, `batched_rejections`, `sample`, `changed`, `escalated`, `method`), and the single verdict on each re-verified finding in `verification.single_recheck`.
7. Budget short for the sample or the escalation → `run_status: "incomplete"`, `incomplete_reason: "validation_budget_exhausted"`, and the report says which batched confirmations were not re-verified.

## Budget

When the user sets a budget (or you propose one for a large target), record `run.budget` as the maximum number of agent invocations (hunters + critics + verifiers + rejection checkers + arbiters + signal checkers). Before wave 1:

1. Estimate: units → hunters, expected candidates (≈ signals triaged as plausible) → verifiers, critics per profile.
2. **Reserve first**: the critic passes the profile requires and the verification reserve, at least 30 % of the remaining budget. Hunters spend only what is left. The verification reserve has two parts:
   - first verification — `per-candidate`: 1 verifier per expected candidate; `batched`: 1 per expected critical/high candidate + ⌈rest ÷ 6⌉ per control group + a few singles for batched verdicts that come back high;
   - **rejection check** — 1 second verifier per expected rejection + 1 arbiter per 3 expected rejections (at least 1). Expected rejections = the larger of 25 % of expected candidates and the rejection rate of a prior run on this target.
   - **confirmation sampling** (`batched` only) — max(3, 15 % of expected batched candidates) single verifiers. Escalation is not pre-funded: if a sample changes and the budget cannot re-verify every batched confirmation, the run is `incomplete` (step 6).
   - **dismissed-signal sampling** — 1 signal re-checker per control group with dismissed signals (each sees at most 12 signals), plus 1 re-triage hunter per control whose sample turns up a candidate. Estimate dismissed signals as the scan hits minus the expected candidates.
3. If the budget cannot fund one wave plus its critic plus verification (both parts), launch nothing: tell the user what it can fund and propose a narrower scope, the quick profile, or batched verification.
4. If candidates outgrow the verification reserve: stop hunting, verify in severity order, set `run_status: "incomplete"` with `incomplete_reason: "validation_budget_exhausted"`, and list unverified candidates as ledger units in `candidate` status. Never put an unverified candidate into `findings` of a complete run.
5. If the reserve runs out during the rejection check: run the checks in proposed-severity order (highest first) while the budget lasts, then stop and set `run_status: "incomplete"` with `incomplete_reason: "validation_budget_exhausted"`. Every rejected candidate whose check did not finish gets `rejection_check: { "status": "pending", "reason": "…" }` and is listed in REPORT.md under **Rejections not second-checked** (Turkish: "İkinci kontrolden geçmemiş retler"). An unchecked rejection is never dropped from the report and never makes a run complete.

6. If the budget runs out during confirmation or dismissed-signal sampling: stop, set `run_status: "incomplete"` with `incomplete_reason: "validation_budget_exhausted"`, and record the shortfall (`run.confirmation_sampling`, ledger `signal_triage` with a `reason`). Sampling is never skipped silently.

Never exceed a user-set budget silently. Record actual counts in `run.agents` (`rejection_checkers`, `arbiters` and `signal_checkers` separately).

## Prior runs

Look for earlier runs in `<target>/.security-hardening/run-*/` (and any path the user names). For each compatible `findings.json` / `coverage-ledger.json` (schema 2.0; for 1.0 reports use titles, controls and locations as a weaker match):

1. Compare the relevant current source with each prior record. A prior commit hash alone does not prove a path is unchanged — look at the file.
2. Prior finding, source unchanged, root cause still present → carry it: seed a `planned` unit with `added_by: "prior-run"`, give it to a verifier (not to hunters — keep it off the hunters' list so it does not anchor them), and report it with `delta: "still-open"`.
3. Prior finding, relevant source changed → seed a revalidation unit; the finding is reported only if current verification establishes it (`delta: "still-open"` or `"changed"`), otherwise it goes to `fixed_since_prior` with evidence that the root cause is gone.
4. Prior `fixed` finding that is present again → `delta: "reopened"`.
5. Prior `rejected_candidates`: suppress only the **same claim on unchanged source**, and only when the prior rejection was upheld by the rejection check (`rejection_check.status: "upheld"`). A prior rejection without one (a report from before 1.3.0, or `pending`) is not settled: give the claim to a verifier again. The unit is still covered this run.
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
  "new_surfaces": [ { "control": "C..", "surface": "…", "why": "found while reading, not in my units" } ],
  "dismissed_signals": [ { "ref": "<rule>@<file>:<line>", "control": "C..", "reason": "one line: why it is harmless" } ] }
Every signal you were given ends either in a candidate (cite its ref in the trace) or in dismissed_signals with a reason.
```

When results return: mark units `covered` (with evidence and owner) or `blocked`/`deferred` (with reason); add `new_surfaces` as `planned` units (`added_by: "hunter"`); give every candidate a ledger link (`candidate` status on its unit until verified). Merge candidates with the same root cause (same fingerprint) before verification. Keep every dismissed signal (ref, control, reason) for sampling; a signal the hunter neither promoted nor dismissed counts as dismissed without a reason.

### Dismissed-signal sampling (every profile)

Hunters triage scan signals and drop most of them. In the first large real run, about 650 signals were dismissed by hunters and never reached a verifier: if a hunter throws away a real vulnerability as "noise", nothing downstream ever sees it. So after each wave:

1. Per control, count the signals hunters dismissed. **Sample** at random from them: at least **3** or **5 %**, whichever is larger (all of them when there are fewer than 3). Use a stated method and record the sample before checking it.
2. Give each control group's sample to a **fresh signal re-checker** (Signal re-check prompt): the signal refs and the code around them, **not** the hunter's dismissal reason. At most 12 signals per re-checker.
3. A sampled signal that the re-checker turns into a candidate goes through normal verification (and, if rejected, the rejection check).
4. **A candidate in the sample → reopen the control**: every dismissed signal of that control goes to a fresh hunter for triage again (`reopened: true`). Its new candidates are verified as usual; its new dismissals are not sampled again in this wave.
5. Record per control in the ledger's `signal_triage` (`dismissed`, `sampled`, `sample_candidates`, `reopened`) and the totals in `run.signal_sampling`; the report's coverage section states them ("n dismissed signals, n sampled, n candidates from the sample").

### Signal re-check prompt template

```
You are a signal re-checker for a security assessment. Read-only: do not edit files, do not run the target's code,
do not contact any network service.
Target: <absolute path>
Read <skill-dir>/references/controls/<file>.md (the sections for these controls: pass criteria and false-positive traps)
and the stack file.
Scanner signals that were judged harmless (you are not told why):
  [S-01] <rule> <control> at <file>:<line> — <scanner note>
  [S-02] …   (at most 12)

For EACH signal on its own: open the file at that line, find who controls the value or reaches the code, and decide
whether it is really harmless here. A signal is harmless only if you can name the line that makes it harmless (escaping,
a bound parameter, a constant, dead/test-only code, a guard that runs first). "Looks like the usual false positive" is
not a reason.

Return ONLY: { "results": [ { "id": "S-01", "verdict": "harmless|candidate|unsure", "evidence": "file:line why",
  "candidate": { "control": "C..", "title": "…", "kind": "…", "attacker": "…", "locations": [{"path":"…","line":0}],
  "trace": "…", "result": "…", "proposed_severity": "…" } } ] }
"candidate" for verdicts candidate and unsure. "unsure" is treated like "candidate": it is verified and reopens the control.
```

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

Every candidate goes to a **fresh** verifier that did not hunt it. The verifier gets the claim, not the hunter's reasoning: fingerprint, control, title, attacker, locations, claimed result. It must reach its own conclusion from source. In `per-candidate` mode every candidate gets its own verifier; in `batched` mode medium/low/info candidates share one (see [Verification mode](#verification-mode)). Every rejection then goes through the rejection check.

### Verifier prompt template

Used for every single verification: the first verifier in `per-candidate` mode, critical/high candidates and re-checks in `batched` mode, and the second verifier of the rejection check.

```
You are an independent verifier. Read-only. Your job is to try to REFUTE this security claim from the source code.
Target: <path>
Claim: <control> <title>. Attacker: <attacker>. Locations: <file:line list>. Claimed result: <result>.
Read <skill-dir>/references/controls/<file>.md (the control's false-positive traps) and the stack file.

Independently trace the path: entry point → middleware/guards → handler → sink. Look for what would make the claim false:
framework defaults, global middleware, upstream validation or authorization, unreachable/dead/test-only code,
configuration that disables the path, a type or schema that constrains the input, a deployment fact in the repo.
A defense refutes the claim only if it runs on this path before the sink and actually stops the claimed result.

Return ONLY: { "verdict": "confirmed|rejected|needs-verification", "evidence": "your own trace with file:line",
  "corrected_locations": [...], "severity": "critical|high|medium|low|info", "severity_reason": "…",
  "attacker": "…", "missing_fact": "…only for needs-verification: the exact outside fact and how the owner can check it" }
```

### Batched verifier prompt template

Only in `batched` mode, only for medium/low/info candidates of one control group, at most 6 claims.

```
You are an independent verifier. Read-only. You get up to 6 security claims from one control group. Your job is to try
to REFUTE each claim from the source code — each one on its own, as if it were the only one.
Target: <path>
Read <skill-dir>/references/controls/<file>.md (the false-positive traps) and the stack file.
Claims:
  [K-01] <control> <title>. Attacker: <attacker>. Locations: <file:line list>. Claimed result: <result>.
  [K-02] …

For EVERY claim separately: open its own locations and trace its own path (entry point → middleware/guards → handler →
sink). Look for what would make it false: framework defaults, global middleware, upstream validation or authorization,
unreachable/dead/test-only code, configuration that disables the path, a type or schema that constrains the input.
A defense refutes a claim only if it runs on that claim's path before the sink and actually stops the claimed result.

Rules for a batch:
- A verdict on one claim is never evidence for another. Claims that look alike do NOT get the same verdict because they
  look alike: two handlers with the same check can differ in one line (a missing return, another variable, another
  mount order). Read each one.
- "Same as K-01", "see above", or one trace reused for several claims is not an answer. If two claims share a root cause,
  say so in shared_root_cause_with — and still give each its own verdict and its own file:line evidence.
- If you cannot finish a claim with your own trace, return needs-verification with missing_fact "not traced in batch".
  Do not guess.

Return ONLY: { "results": [ { "id": "K-01", "verdict": "confirmed|rejected|needs-verification",
  "evidence": "your own trace with file:line", "corrected_locations": [...], "severity": "critical|high|medium|low|info",
  "severity_reason": "…", "attacker": "…", "missing_fact": "…", "shared_root_cause_with": [] } ] }
Exactly one result per claim, in the order given.
```

### Rejection check (every profile, both modes)

A rejection is the verdict nobody reads again: a confirmed finding is re-checked by the final record verification and read by the owner, a rejected candidate becomes one line in a table. A real vulnerability rejected by mistake stays hidden as "rejected" in the report and is suppressed in the next run too. So **no rejection is final on one verifier's word**:

1. Every `rejected` verdict — single or batched — goes to a **second, fresh** verifier with the Verifier prompt, alone, never in a batch. It gets only the claim as the hunter stated it: control, title, attacker, the hunter's original locations, claimed result. It does **not** get the hunter's trace, the first verifier's verdict, evidence or corrected locations, or the fact that the claim was rejected.
2. Second verdict `rejected` → the rejection is **upheld**. Keep both reasons.
3. Second verdict `confirmed` or `needs-verification` → the verifiers split. A fresh **arbiter** (Arbiter prompt) gets the claim and both verifiers' verdicts and evidence — still not the hunter's reasoning — and decides from source.
4. Arbiter `rejected` → upheld. Arbiter `confirmed` or `needs-verification` → the candidate is a finding, reconciled as below, with `verification.rejection_check` recording the overturned rejection.
5. You (the parent) never settle a split yourself, never skip the check because a rejection "looks obvious", and never send the second verifier a weaker claim than the hunter's.
6. Run the checks as rejections arrive or after the first verification of all candidates, always before the final record verification. With budget short, in proposed-severity order (Budget, step 5).

### Arbiter prompt template

```
You are the arbiter between two independent verifiers who disagree about a security claim. Read-only.
Target: <path>
Claim: <control> <title>. Attacker: <attacker>. Locations: <hunter's file:line list>. Claimed result: <result>.
Verifier A — verdict: rejected. Evidence: <A's trace>.
Verifier B — verdict: <confirmed|needs-verification>. Evidence: <B's trace>.
Read <skill-dir>/references/controls/<file>.md and the stack file.

Do not pick the more convincing text. Open the source at every location both traces cite and trace the path yourself.
A rejection stands only if the defense it names is in the source, runs on this exact path before the sink, and stops the
claimed result. Check that: the check ends the request (it returns or throws, it does not only set a status); the value
that was validated is the value that is used; the guard is registered before this route on this path; what the defense
trusts (a header, a key, an id) is not attacker-controlled; no second path reaches the same sink. When the refutation
rests on a fact outside the repository, the verdict is needs-verification, not rejected.

Return ONLY: { "verdict": "confirmed|rejected|needs-verification", "evidence": "your own trace with file:line",
  "decisive_point": "the line or fact that decides it, and which verifier missed it",
  "corrected_locations": [...], "severity": "critical|high|medium|low|info", "severity_reason": "…",
  "attacker": "…", "missing_fact": "…only for needs-verification" }
```

### Parent reconciliation

- `confirmed` → finding with `verification: { status: "verified", method: "independent-agent" }`, `confidence: "confirmed"`. Use the verifier's corrected locations; when hunter and verifier disagree on severity, decide yourself from the evidence and write the reason in `notes`. Batched: add `verification.batch`, unless the deciding verification was single.
- `needs-verification` → finding with `confidence: "needs-verification"` (or `likely` when only one runtime fact is open), `verification.status: "verified"` (the boundary hypothesis was checked; the outside fact is the open part) and a `needs_verification` entry.
- `rejected` → rejection check. Upheld → `rejected_candidates` with the first verifier's reason and `rejection_check: { status: "upheld", second: {…}, arbiter: {…} }` (arbiter only after a split). Overturned → a finding as above, with `verification.rejection_check`. Do not report an upheld rejection.
- Confirmation sampling (batched): a sampled or escalated finding keeps its `verification.batch` and gets `verification.single_recheck: { verdict, method, evidence }`; the single verdict decides.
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

1. Hunters that see each other's candidates (anchoring), a verifier that sees the hunter's reasoning, or a second verifier that knows the claim was rejected.
2. Marking a unit `covered` because a hunter was assigned to it, without evidence of what was read.
3. Reporting an unverified candidate as a finding in a complete run.
4. Treating a clean critic pass as proof of security.
5. Letting a prior run's `covered` stand in for this run's coverage.
6. Silent budget overrun or silently thinning verification to save cost — including switching to `batched` without the user, batching a critical/high candidate, or skipping a rejection check, a confirmation sample or a dismissed-signal sample.
7. Prose in REPORT.md that says more than `findings.json`.
8. Treating "no rejections" or "every signal was noise" as good news without sampling it.
