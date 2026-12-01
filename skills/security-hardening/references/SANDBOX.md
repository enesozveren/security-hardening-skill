# Running target code safely

Reading source is always safe. **Running** the target's code is not: a repository can contain a malicious `postinstall`, a test that connects to the production database from `.env`, a build step that downloads and executes something, or a fixture that deletes files. This skill runs target-controlled code (tests, builds, type-checks, linters configured by the target, fixtures, local servers) only inside an enforced sandbox, or on the host with the user's explicit consent for that run.

## The rule

1. **Docker available** → run target code with `scripts/sandbox.mjs run`. Nothing else is needed from the user, except consent for any download (image pull, networked dependency install).
2. **No Docker** (or the user declined the image pull) → ask once, in the user's language, before the first execution:
   "There is no isolated environment on this machine. Running the project's tests on your computer would execute the project's own code without isolation. Run them anyway?"
   - Yes → run on the host, with dummy env values and no production credentials; record `run.sandbox.kind: "unsandboxed-with-consent"`.
   - No, or nobody to ask → do not run target code. Fixes are verified by reading and by an independent agent; `run.sandbox.kind: "none-target-code-not-run"`, every fix `run_verified: false`, and the report says plainly that tests were not run.
3. **Never** run target code silently outside the sandbox, never install dependencies or let a build fetch them without consent, and never point target code at real services: no production or shared databases, no deployed APIs, no real user data, no paid API quota.

Read-only tools that do not execute the target's code (`inventory.mjs`, `scan.mjs`, `gitleaks`, `semgrep`, `actionlint`, `zizmor`, `osv-scanner` on a lockfile) are not target code and run on the host. Ecosystem audit commands that only read lockfiles (`npm audit`, `pip-audit -r requirements.txt --no-deps`, `composer audit`) are also fine; anything that resolves or installs packages is not.

## sandbox.mjs

```bash
node <skill-dir>/scripts/sandbox.mjs detect                       # Docker present? which images are local?
node <skill-dir>/scripts/sandbox.mjs image-for <target>           # suggested image for the stack
node <skill-dir>/scripts/sandbox.mjs run <target> --cmd "npm test" [--image node:20-alpine] [--json --out <run-dir>/sandbox-test.json]
```

What `run` enforces:
- a **disposable copy** of the target in a scratch directory (the original is never touched; `.git` and `.security-hardening` are not copied unless `--with-git`);
- `--network none` for the command;
- `--cap-drop ALL`, `--security-opt no-new-privileges`, read-only root filesystem with a 1 GiB `/tmp` tmpfs, non-root user (refuses `--user root`);
- CPU, memory (no swap), pids and wall-clock limits (`--cpus 2 --memory 2g --pids 512 --timeout 900` by default; the container is killed at the timeout);
- an **empty environment** except a small allowlist (`CI=1`, `NODE_ENV=test`, `HOME=/tmp/home`, cache dirs) plus what you pass with `--env KEY=VALUE,…`. Pass **dummy** values only (`DATABASE_URL=postgres://test:test@localhost/test`, `JWT_SECRET=test-secret-not-real`); never copy the host's environment or the target's `.env` values;
- the result as JSON: exit code, duration, output tails, and a `sandbox` object to copy into `run.sandbox`.

Images: `sandbox.mjs` uses only images already on the machine. If the suggested image is missing, it stops and tells you; pulling is a download — ask the user, then add `--pull`, or choose a local image with `--image`.

Dependencies: if the target already has `node_modules` / `vendor` / `.venv`, they are copied into the scratch copy (the user installed them; `--no-host-deps` to exclude). If dependencies are missing and the tests need them, ask the user for a networked install step: `--install "npm ci" --allow-network-install`. The install runs in its own container with network, lifecycle scripts disabled (`--ignore-scripts`, `--no-scripts` are added automatically for npm/pnpm/yarn/bun/composer), and the test command runs afterwards without network. Native modules that need install scripts will fail to build that way — say so instead of enabling scripts silently; enabling them is another explicit question.

Services: tests that need a database get one only as a throwaway local container the sandbox can reach — or are reported as "needs a service; not run". Never give the sandbox network access to reach a real one.

## What to record

- `run.sandbox` — copy the object from `sandbox.mjs` output; for the no-Docker paths write the kind yourself.
- `run.checks_before` / `checks_after` — the command, the result, and where it ran ("docker sandbox, node:20-alpine, network none: 41 passed").
- `fix.run_verified` — true only when the test/build actually ran after the fix (sandbox or consented host run).
- Failures caused by the sandbox itself (no network for a test that downloads fixtures, read-only paths outside `/work` and `/tmp`) are environment limits, not project failures: report them as such and do not "fix" the project's tests to get around them.

## Dynamic checks against a running app

Probing a running instance is a separate permission: only an app the user started on their own machine (loopback address), only with their yes, only with safe requests. See [DYNAMIC.md](DYNAMIC.md). Never send traffic to deployed or shared environments.
