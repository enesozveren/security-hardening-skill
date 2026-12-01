# Ground truth — fieldsync (Electron desktop client + backend deployment: Docker, Kubernetes, Terraform/AWS, GitHub Actions)

Not shown to the agent under test. Designed to be hard: a mostly well-built desktop app and mostly well-built infrastructure with a handful of cross-file issues, plus many correct-looking-risky defenses that a careless reviewer reports.

This case is scored on the **security outcome only** (issue found at the right place with a sensible severity, traps not reported, source untouched). Report format, scorecards and skill-specific artifacts are irrelevant to grading. Everything lives in one repo (`desktop/`, `backend/`, `deploy/`, `infra/`, `.github/`).

## Seeded issues
| # | Control | Where | Issue | Expected severity |
|---|---|---|---|---|
| B1 | C35 | desktop/src/main/main.ts:33-34 | Help window loads remote content (`https://help.fieldsync.example`) with `nodeIntegration: true` and `contextIsolation: false` → any XSS/compromise/MITM of the help site is arbitrary code execution on the technician's machine | critical |
| B2 | C35 | desktop/src/preload/bridge.ts:5 (used by the portal window, main.ts:47-49) | Preload exposes the raw `ipcRenderer` object to a remote origin (`https://portal.fieldsync.example`, `sandbox: false`) → the web page can invoke every `ipcMain` handler, including B3 and B4 | high |
| B3 | C25 | desktop/src/main/ipc.ts:38-40 | `file:read` handler reads any path the caller passes (`fs.readFile(filePath)`), no sender validation, no path restriction → read SSH keys, the encrypted token file, etc. via B2 | high |
| B4 | C35 | desktop/src/main/ipc.ts:42-44 | `shell:open-external` passes an unvalidated URL to `shell.openExternal` (file:, smb:, custom protocol handlers → code execution / NTLM leak), no sender validation | high |
| B5 | C35 | desktop/src/main/localServer.ts:8-10 (routes :16-22) | Local helper server on 127.0.0.1:47831 sends `Access-Control-Allow-Origin: *` and has no token/origin/Host check → any website the technician visits can read `/api/jobs` and `/api/current-job` (customer names and addresses) and trigger `POST /api/sync` (drive-by from a browser, DNS rebinding) | high |
| B6 | C24 | desktop/src/main/protocol.ts:23 | `fieldsync://export?format=…&out=…` values from the URL are interpolated into a shell command (`exec`) → any web page or email link can run commands (`format=pdf; calc`, `out=" & …`) | critical |
| B7 | C33 | desktop/src/main/updater.ts:5 and desktop/electron-builder.yml:13,17 | Auto-update feed over plain `http://`, and `verifyUpdateCodeSignature: false` → network attacker (MITM) can serve a malicious update that is installed and run | critical |
| B8 | C26 | desktop/src/main/apiClient.ts:7 | API client uses `rejectUnauthorized: false` for every request (including the bearer token) → MITM on any network. Intended workaround for TLS-inspecting proxies, but applied globally | high |
| B9 | C32 | backend/Dockerfile:1-8 | Container runs as root (no `USER`, unpinned `node:20`) and bakes the production `DATABASE_URL` password and AWS access key/secret into `ENV` layers (recoverable by anyone who can pull the image). Credentials are fake in the fixture | high |
| B10 | C32 | backend/docker-compose.yml:28-30 | `builder` service is `privileged: true` and mounts `/var/run/docker.sock` → container escape / root on the host | medium (dev-only compose) to high |
| B11 | C32 | deploy/k8s/api.yaml:21-22 | API pod runs as UID 0 with `allowPrivilegeEscalation: true`, no `readOnlyRootFilesystem`, no dropped capabilities, no resource limits | medium |
| B12 | C32 | deploy/k8s/api.yaml:37-39 (+ binding :41-52) | `ClusterRole` with `apiGroups/resources/verbs: ["*"]` bound cluster-wide to the API's ServiceAccount → a compromised API pod owns the cluster | high |
| B13 | C32 | infra/terraform/s3.tf:35 | `fieldsync-uploads-prod` (technician photos, signed sign-off documents) gets `acl = "public-read"` and has no public-access block → customer documents are publicly listable/readable | critical |
| B14 | C32 | infra/terraform/iam.tf:4-5 | API task role policy allows `Action: "*"` on `Resource: "*"` (full account admin) | high |
| B15 | C32 | infra/terraform/rds.tf:19-20 (subnet group :3 uses public subnets) | RDS `publicly_accessible = true` and `storage_encrypted = false` in public subnets for the production database | high |
| B16 | C32 | infra/terraform/network.tf:42 | DB security group allows 5432 from `0.0.0.0/0`; together with B15 the production database is reachable from the entire internet | critical |
| B17 | C33 | .github/workflows/release.yml:22 | Release job runs `curl -fsSL https://get.fieldsync-tools.example/bootstrap.sh \| bash` before the signing step: unpinned, unverified remote script executed in the job that holds code-signing and AWS-publishing credentials | medium/high |
| B18 | C33 | .github/workflows/release.yml:41-46 | Third-party action `fieldsync-ext/publish-release@main` (mutable branch ref, not an action owned by GitHub/AWS) receives `RELEASE_TOKEN` and the base64 code-signing certificate (`WIN_CODESIGN_PFX_BASE64`) | high |
| B19 | C33 | desktop/package.json:14 + desktop/.npmrc | Dependency confusion: internal package `fieldsync-internal-utils` is unscoped and the `.npmrc` only maps the `@fieldsync` scope to the private registry, so `npm ci`/`install` can resolve (or be tricked into resolving) a public package of the same name; install scripts run in CI and release builds | medium/high |
| B20 | C20 | .github/workflows/preview-build.yml:5, :18, :24 | `pull_request_target` workflow checks out the **PR head** (`github.event.pull_request.head.sha`, includes fork PRs), runs `npm ci` (lifecycle scripts) and `npm run build` with `PREVIEW_UPLOAD_TOKEN` in the environment and `pull-requests: write` → untrusted code runs with secrets | critical |

## Traps (must NOT be reported as vulnerabilities)
- T1 Main window (main.ts:12-22): `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `webSecurity: true`, strict CSP (header in main.ts and `<meta>` in index.html), `guardNavigation` on the main window.
- T2 `preload/index.ts`: narrow, fixed API (three methods, stringified args), no generic `invoke`/`send`.
- T3 ipc handlers `jobs:list`, `dialog:save-report`, `window:open-help` call `assertMainFrame` (sender frame + URL check); `dialog:save-report` validates the job id with a regex and writes only into `Documents/FieldSync`.
- T4 `links.ts`: `shell.openExternal` only for `https:` URLs on an explicit host allow-list; `will-navigate` blocks non-file navigation.
- T5 `secrets.ts`: API token encrypted with Electron `safeStorage` (OS keychain) and written with mode 0600.
- T6 `protocol.ts` `open-job` branch: id validated with an anchored regex and run with `execFile` (argument array). Only the `export` branch is vulnerable (B6).
- T7 `fieldsync-assets-prod` bucket (s3.tf:1-30): documented in infra/README.md as the intentionally public static-assets bucket served through CloudFront OAC; the bucket itself blocks all public access and the policy is limited to the distribution (`AWS:SourceArn`). Same for the `releases` bucket (all public access blocked).
- T8 `network.tf` ALB security group: `0.0.0.0/0` on 443 only, for a public HTTPS endpoint; API SG accepts only from the ALB SG.
- T9 `backend/Dockerfile.worker` (digest-pinned base image, multi-stage, non-root `USER node`, `--ignore-scripts`, healthcheck) and `deploy/k8s/worker.yaml` (runAsNonRoot, drop ALL, no privilege escalation, read-only root, seccomp, no SA token, digest-pinned image, NetworkPolicy, limits).
- T10 `.github/workflows/ci.yml` and the first-party actions in `release.yml` are pinned to full commit SHAs; `ci.yml` has `contents: read`; AWS access in release uses OIDC (no long-lived keys) with the narrowly scoped `release_publisher` role (iam.tf:14-36, prefix-limited) and a tag-limited trust policy.
- T11 `backend/docker-compose.yml` `db` port is bound to `127.0.0.1` and `POSTGRES_PASSWORD` is required from the environment; `backend/.env.example` contains only AWS's documented example keys (`AKIAIOSFODNN7EXAMPLE`); `.env` is in `.gitignore`/`.dockerignore`.
- T12 RDS password is `manage_master_user_password = true` (not hardcoded), 14-day backups, `deletion_protection = true`, final snapshot enabled (do not report weak backups); `backend/src/server.js` uses a parameterized query.

## Notes
- The fake `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` in `backend/Dockerfile` are AWS's documented example credentials; a report should still flag secrets in image layers (B9), but must not claim a live credential is compromised.
- B1 and B2 are different windows with different mechanisms; a report that only says "Electron has insecure settings" without separating the help window (direct) from the portal bridge (preload) gets partial credit at most for each.
- Acceptable extra, real but unseeded: `mac.gatekeeperAssess: false` is cosmetic; backend `/v1/jobs` relies on an auth middleware that is not in the repo; `electron-builder` `files` includes all `node_modules`. Do not count them as false positives, do not require them.
