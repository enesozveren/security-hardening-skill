# Platform controls

C32 Cloud, IaC, container & deployment configuration · C34 Mobile app security · C35 Desktop apps & local IPC · C36 Memory safety & native code

These four controls cover the layer *under or around* the web application: how it is packaged and deployed (C32), and the non-web runtimes that ship to user devices (C34, C35) or process raw bytes in unsafe languages (C36). Each is gated by the files present, so a pure web application marks C34, C35 and C36 `not-applicable` with a one-line reason and spends its effort on C32.

Two rules apply to all four:
- **Configuration is evidence, not proof.** A manifest or Terraform file shows what the repository *asks for*. Cloud console state, store listings, signing keys, device policies and the platform's own defaults live outside the repository: when the deciding fact is outside, the status is `needs-verification` and the entry names the exact owner check (see each section).
- **Everything shipped to a device is public.** Anything inside an APK, IPA, Electron `asar`, desktop installer or native binary can be extracted by the user. Treat client code as untrusted for authorization, pricing, entitlements and secrecy; the trust boundary is the backend (C02, C11).

## Contents
- [C32 Cloud, IaC, container & deployment configuration](#c32-cloud-iac-container--deployment-configuration)
- [C34 Mobile app security](#c34-mobile-app-security)
- [C35 Desktop apps & local IPC](#c35-desktop-apps--local-ipc)
- [C36 Memory safety & native code](#c36-memory-safety--native-code)

---

## C32 Cloud, IaC, container & deployment configuration

**Applies when** the repository contains any of: `Dockerfile*` / `Containerfile`, `docker-compose*.yml`, `.dockerignore`, Kubernetes manifests (`kind: Deployment|Pod|StatefulSet|DaemonSet|Ingress|ClusterRole`), Helm (`Chart.yaml`, `templates/`, `values*.yaml`), Kustomize, Terraform (`*.tf`, `*.tfvars`), CloudFormation/SAM (`template.yaml` with `AWSTemplateFormatVersion`), CDK/Pulumi (`cdk.json`, `Pulumi.yaml`), Bicep/ARM, Serverless Framework (`serverless.yml`), PaaS descriptors (`vercel.json`, `netlify.toml`, `fly.toml`, `render.yaml`, `app.yaml`, `Procfile`, `railway.json`, `wrangler.toml`), or reverse-proxy config (`nginx.conf`, `Caddyfile`, `.htaccess`, `httpd.conf`). If none exist and the README names no hosting, mark `not-applicable` ("no deployment artefacts in the repository") — but still note the deployment is unknown if C12/C20 findings depend on it.

### Pass criteria
- **Images**: the final stage runs as a non-root user (`USER 10001`), base images are pinned to a version tag or digest and are minimal (`-slim`, distroless, alpine), multi-stage builds keep compilers and build secrets out of the runtime image, and a `.dockerignore` excludes `.git`, `.env*`, keys and `node_modules`.
- **No secrets in layers**: no `ENV`/`ARG`/`COPY` of credentials, no `RUN echo $TOKEN > ~/.npmrc`. Build-time secrets use BuildKit `--mount=type=secret` (or SSH mounts); runtime secrets come from the platform's secret store or env injected at deploy time.
- **Supply of build inputs is verified**: no `ADD https://…`, no `curl | sh`, downloads are version-pinned and checksum-verified, package installs use lockfiles (`npm ci`, `pip --require-hashes` where practical).
- **Compose / local stacks**: no `privileged: true`, no host network, no Docker socket mount, DB/cache ports bound to `127.0.0.1` or not published, no default credentials in any file used beyond a laptop.
- **Kubernetes**: every workload sets `securityContext` with `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true` (with explicit writable `emptyDir` mounts), `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`; no `hostNetwork`/`hostPID`/`hostIPC`/`hostPath`; `automountServiceAccountToken: false` unless the pod calls the API; resource requests and limits; liveness/readiness probes. RBAC grants named verbs on named resources — no `*`, no `cluster-admin` for workloads. A default-deny `NetworkPolicy` exists per namespace. Secrets are `Secret` objects (or an external secret operator), never `ConfigMap` values or plaintext in `values.yaml`.
- **Cloud IaC**: storage is private with public-access block on; databases are not publicly accessible, are encrypted at rest and have backups; security groups do not open SSH/RDP/DB/admin ports to `0.0.0.0/0`; IAM follows least privilege (no `Action: "*"`, no `Resource: "*"` on sensitive actions, no wildcard `Principal` without a tight `Condition`); EC2 requires IMDSv2 (`http_tokens = "required"`); logging is on (CloudTrail, S3/ALB access logs, VPC flow logs, audit logs); KMS keys rotate; TLS policies exclude TLS 1.0/1.1; state files and `*.tfvars` with secrets are not committed (remote encrypted backend).
- **Serverless**: function URLs / API routes have an authorizer or do their own authentication; each function has its own narrowly scoped role; environment variables hold references, not live secrets in committed config.
- **PaaS and edge config**: no secrets in `vercel.json` / `netlify.toml` / `fly.toml` / `render.yaml` / `app.yaml`; security headers and redirects defined deliberately; preview deployments are not wired to production data; `debug`/`DEBUG` flags off in production environments.
- **Web server config**: `server_tokens off`, `autoindex off`, TLS ≥ 1.2 with modern ciphers, `alias`/`root` paths mapped without off-by-slash errors, hidden files (`.git`, `.env`) denied, proxy only trusts forwarding headers set by the known upstream, request size and timeout limits set, and security headers present (cross-ref C15/C31).

### How to check
1. Run the inventory's applicability hints, then list every deployment artefact by type. Note which one is the **production** path (README, CI deploy job, `fly.toml` app name) — severity depends on it. Dev-only compose files are rated low unless the same file is used in CI deploys or documented for production.
2. **Read-only scanners on the host (they parse config, they do not execute the target)** — use whichever are installed, never install anything silently:
   - `hadolint Dockerfile` (Dockerfile lint + shellcheck of `RUN`)
   - `checkov -d . --quiet --compact` (Terraform, CloudFormation, Kubernetes, Dockerfile, GitHub Actions)
   - `trivy config .` or `tfsec .` (IaC misconfiguration; **not** `trivy image`/`fs` with network DB updates unless the user agrees — those download)
   - `kube-linter lint <dir>` and `kubesec scan manifest.yaml`; `helm template . | kube-linter lint -` renders Helm locally without a cluster (the chart's templates are data; do not `helm install`)
   - `terraform validate` needs provider downloads — skip unless already initialised; never `terraform plan/apply` (needs credentials and touches real accounts).
   Treat tool output as signals; read the file before reporting. If none are installed, say so in `run.limitations` and review by hand with the grep list below.
3. **Dockerfile signals**: `^USER` (last one wins), `FROM .*:latest`, `^ADD\s+https?://`, `curl|wget … | sh`, `ENV|ARG` names containing `SECRET|TOKEN|PASSWORD|KEY`, `COPY . .` without `.dockerignore`, `chmod 777`, `--no-check-certificate`, `curl -k`, installed `sudo`/`openssh-server`, `EXPOSE 22`.
4. **Compose**: `privileged`, `network_mode: host`, `docker.sock`, `ports:` entries for 5432/3306/27017/6379/9200/11211, `cap_add`, `devices`, `environment:` with `*_PASSWORD`, and whether `env_file` points to a committed file.
5. **Kubernetes/Helm**: for each workload read the pod spec and merge `values.yaml` defaults — the manifest may be safe while `values.yaml` flips `securityContext` off. Grep `hostPath`, `hostNetwork`, `privileged`, `automountServiceAccountToken`, `kind: ClusterRoleBinding`, `verbs:\s*\[?"\*"`, `resources:\s*\[?"\*"`, `kind: ConfigMap` with `password|key|token|secret` in `data`, `type: LoadBalancer` / `Ingress` without TLS or auth annotations, absence of `kind: NetworkPolicy`.
6. **Terraform/CFN/Pulumi/Bicep**: grep `0.0.0.0/0`, `::/0`, `"*"` in `Action|Resource|Principal`, `acl = "public`, `block_public_acls = false`, `publicly_accessible`, `storage_encrypted|encrypted = false`, `http_tokens`, `enable_key_rotation`, `force_ssl|secure_transport`, `deletion_protection = false` on prod data, `skip_final_snapshot`, `logging`/`enable_logging`/`cloudtrail`, `authorization_type = "NONE"`, hard-coded keys in `provider "aws" { access_key = … }`, `default` passwords in `aws_db_instance.password` (should be `manage_master_user_password` or a secret reference), committed `terraform.tfstate`.
7. **Serverless / PaaS**: read each function's role (`iamRoleStatements`, `Policies`), event sources (HTTP events with `authorizer`), and environment blocks. For `vercel.json`/`netlify.toml` check `headers`, `redirects`, and whether secrets sit in `env`/`build.environment`.
8. **Web server config**: for nginx, read every `location` with `alias` — the location prefix and alias path must both end in `/` or neither. Check `proxy_set_header X-Forwarded-For $http_x_forwarded_for` (appends client-forged values; the app must only trust the proxy's own `$remote_addr`), `add_header` inheritance (an `add_header` in a nested block drops the parent's headers), `proxy_pass` with user-controlled variables (SSRF into internal hosts), `client_max_body_size`, `ssl_protocols`.
9. **CI/CD deploy workflows** are covered by C33; but check here that deploy credentials are scoped (OIDC role assumption rather than long-lived keys) and that the production deploy needs a protected branch/approval.
10. Items not decidable from files (a bucket's actual ACL in the console, whether the cluster enforces Pod Security Admission, whether the VPC has a WAF) → `needs-verification` with the exact owner check, e.g. "Owner: run `aws s3api get-public-access-block --bucket <name>` and confirm all four flags are `true`" or "Owner: `kubectl get ns <ns> -o jsonpath='{.metadata.labels}'` shows `pod-security.kubernetes.io/enforce=restricted`".

### False-positive traps
- `0.0.0.0/0` on **egress** rules, or on ports 80/443 of a public load balancer/CDN origin, is normal. It is a finding on 22, 3389, DB, cache, Kubernetes API and admin ports.
- `"Resource": "*"` is required for some IAM actions that do not support resource-level permissions (e.g. `ec2:Describe*`, `logs:CreateLogGroup` patterns). Judge the *action* list first; `Action: "*"` is the real alarm.
- A public S3 bucket or Azure container that is a deliberate static-asset/website origin with no private data is a design choice (note it); it is a finding when it holds user uploads, backups, logs or state.
- `privileged`, host mounts and the Docker socket are legitimate in a dedicated CI-runner or node-agent (CNI, log shipper) manifest — verify the workload purpose and that it is not co-located with tenant workloads.
- `USER root` in a **builder** stage with a non-root final stage is fine. Only the stage that is the image's runtime matters (`docker build --target` / the last `FROM`).
- `latest` in a throwaway dev compose file or a documented local-dev Dockerfile is low noise; in a release image it hurts reproducibility.
- Helm templated values (`{{ .Values.securityContext }}`) are not flaws by themselves — resolve the defaults and the per-environment overrides.
- `.env.example` with `POSTGRES_PASSWORD=changeme` is documentation; it is a finding only if a deployment config uses it as-is.
- Password-looking `ENV`/`ARG` names with no value (`ARG NPM_TOKEN`) are build-time placeholders; the leak happens only if the value is passed with `--build-arg` and the arg is used outside a secret mount — and even then `docker history` shows it. Check CI build commands for `--build-arg *TOKEN*`.
- Kubernetes `Secret` objects with base64 data in git are **secrets in the repo** (C12) — base64 is not encryption — but they are not a *ConfigMap* finding.
- Scanner output on example or test fixtures (`examples/`, `test/`, `docs/`) — confirm the path is actually deployed.

### Severity guide
- Public object storage holding user data, public/unauthenticated database, security group exposing DB/SSH/RDP to the internet with a real workload behind it, IAM `*:*` attached to an internet-facing workload, live credentials committed in IaC or baked in an image pushed to a registry: **critical–high** (`vulnerability`). Confirm reachability, not just the config line.
- Docker socket / privileged container / hostPath `/` in a workload that processes untrusted input or is multi-tenant: **high**. In a single-purpose node agent or CI runner: **low–medium** `hardening`.
- Container runs as root, no `readOnlyRootFilesystem`, no `capabilities.drop`, missing NetworkPolicy, IMDSv1 allowed, unencrypted EBS/RDS, missing access logging, no KMS rotation, floating `latest` tag: **low–medium** `missing-control`/`hardening` unless an exploit chain exists in the same repo (e.g. an SSRF in the app + IMDSv1 → **high**: cross-reference C23).
- `curl | sh` / `ADD https://` without verification: **medium** (supply-chain compromise of the build); **high** if the host is third-party and the output ships to production.
- Directory listing, `server_tokens`, legacy TLS versions, missing headers: **low**; nginx `alias` off-by-slash traversal reading arbitrary files: **high** if source/secrets are reachable.
- Anything the owner must confirm in a console: `needs-verification`, `confidence: needs-verification`, with a `needs_verification` entry — never rate a console fact as confirmed from IaC alone (drift, manual changes).

### Fix patterns
**Dockerfile**
```dockerfile
FROM node:22.11-bookworm-slim@sha256:<digest> AS build
WORKDIR /app
COPY package*.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci
COPY . .
RUN npm run build

FROM gcr.io/distroless/nodejs22-debian12:nonroot
WORKDIR /app
COPY --from=build --chown=nonroot:nonroot /app/dist ./dist
USER nonroot
CMD ["dist/server.js"]
```
Checksum-verified download instead of `ADD` / `curl | sh`:
```dockerfile
RUN curl -fsSLo /tmp/tool.tgz "https://example.com/tool-1.4.2.tgz" \
 && echo "<sha256>  /tmp/tool.tgz" | sha256sum -c - \
 && tar -xzf /tmp/tool.tgz -C /usr/local/bin && rm /tmp/tool.tgz
```
**Compose**: `ports: ["127.0.0.1:5432:5432"]`, `secrets:` with `POSTGRES_PASSWORD_FILE`, `cap_drop: [ALL]`, `read_only: true`, `security_opt: ["no-new-privileges:true"]`; replace the socket mount with a socket proxy or rootless builder.

**Kubernetes pod spec**
```yaml
spec:
  automountServiceAccountToken: false
  securityContext: { runAsNonRoot: true, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: app
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: ["ALL"] }
      resources: { requests: { cpu: 100m, memory: 128Mi }, limits: { memory: 256Mi } }
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: default-deny }
spec: { podSelector: {}, policyTypes: [Ingress, Egress] }   # then add explicit allows
```
Enforce cluster-wide with the namespace label `pod-security.kubernetes.io/enforce: restricted` (owner action, `needs-verification`).

**Terraform**
```hcl
resource "aws_s3_bucket_public_access_block" "b" {
  bucket = aws_s3_bucket.b.id
  block_public_acls = true  block_public_policy = true
  ignore_public_acls = true restrict_public_buckets = true
}
resource "aws_instance" "app" {
  metadata_options { http_tokens = "required"  http_endpoint = "enabled" }
}
resource "aws_db_instance" "db" {
  publicly_accessible = false  storage_encrypted = true
  manage_master_user_password = true  deletion_protection = true
}
resource "aws_vpc_security_group_ingress_rule" "ssh" {
  cidr_ipv4 = "10.0.0.0/16"  from_port = 22  to_port = 22  ip_protocol = "tcp"
}
```
IAM: list exact actions and ARNs; add `Condition` on `aws:SourceVpce`/`aws:PrincipalOrgID` for any non-private principal.

**nginx**
```nginx
server_tokens off;
location /static/ { alias /srv/static/; }          # both end in /
location ~ /\.(?!well-known) { deny all; }
proxy_set_header X-Forwarded-For $remote_addr;      # only the edge proxy may append
ssl_protocols TLSv1.2 TLSv1.3;
```

---

## C34 Mobile app security

**Applies when** the repository contains `AndroidManifest.xml`, `build.gradle(.kts)` with `com.android.application`, `*.kt`/`*.java` under `app/src/main`, `Info.plist`, `*.xcodeproj`/`*.xcworkspace`, `Podfile`, `Package.swift` for an iOS app target, `pubspec.yaml` with `flutter:` (Flutter), `package.json` with `react-native` or `expo` / `app.json` / `eas.json` (React Native), `capacitor.config.*`/`ionic.config.json`, or `.apk`/`.ipa`/`.aab` build outputs. A backend-only or web-only repository: `not-applicable` ("no mobile app artefacts"). When the app is present, also read the backend it calls: most mobile findings that matter are server-side trust failures (C02, C11).

Cloud/store facts (Play Console signing setup, App Store privacy labels, Firebase security rules, Google API key restrictions) are outside the repo: `needs-verification` with the owner check.

### Pass criteria
- **Android manifest**: `android:exported` is set explicitly on every activity/service/receiver/provider with an intent-filter; exported components that are not the launcher or intended public entry points are protected by a `signature`-level `android:permission` or are `exported="false"`; `android:debuggable` is not `true` in release; `allowBackup="false"` (or data extraction rules exclude sensitive files); `usesCleartextTraffic="false"` with a `network_security_config` that permits cleartext only for named debug domains and does not trust user CAs in release; custom `<permission>` uses `protectionLevel="signature"` for same-vendor IPC; `ContentProvider`s are not exported or enforce `readPermission`/`writePermission`/`grantUriPermissions` narrowly, and file providers expose only specific paths; `PendingIntent`s are `FLAG_IMMUTABLE` unless mutability is required and the intent is explicit.
- **Deep links / App Links / universal links**: verified `https` links (`autoVerify="true"` with `assetlinks.json`; iOS `apple-app-site-association`) are preferred over custom schemes; whatever arrives through a link or intent is treated as hostile input — parsed, allow-listed, never used to build a file path, SQL, WebView URL, or to perform a state-changing action without user confirmation; OAuth redirects use PKCE and verified links, not bare custom schemes.
- **WebView**: loads only first-party content over HTTPS; `setJavaScriptEnabled(true)` only where needed; no `addJavascriptInterface` on pages that can show third-party content; `setAllowFileAccess(false)`, `setAllowFileAccessFromFileURLs(false)`, `setAllowUniversalAccessFromFileURLs(false)`; URL load goes through an allow-list; `onReceivedSslError` never calls `proceed()`; debugging off in release. iOS `WKWebView`: navigation delegate restricts hosts, no `file://` access to broader directories, bridges (`WKScriptMessageHandler`) validate origin.
- **iOS Info.plist / entitlements**: no `NSAllowsArbitraryLoads` (exceptions are per-domain, justified); URL schemes handled defensively; universal links used for sensitive flows; background/screenshot protections considered for sensitive screens; Keychain items use appropriate `kSecAttrAccessible` (`WhenUnlockedThisDeviceOnly` for tokens) and no data protection class is disabled.
- **Secret storage**: tokens, refresh tokens, keys and PII sit in Keychain (iOS) / Keystore-backed `EncryptedSharedPreferences` or `EncryptedFile` (Android) / `flutter_secure_storage` / `react-native-keychain` or `expo-secure-store` — not in `UserDefaults`, plain `SharedPreferences`, `AsyncStorage`, SQLite/Realm without encryption, logs, or the clipboard. Nothing sensitive is written to external storage or world-readable files.
- **Bundle contents**: no private keys, service-account JSON, database passwords, admin tokens or "internal" API keys inside the app, assets, Gradle `buildConfigField`, `.env` bundled by `react-native-dotenv`/`flutter_dotenv`, or `google-services.json` beyond what the client needs. Anything that ships is public; keys that must exist client-side (maps, analytics, Firebase web config) are restricted server-side (package name + SHA-1, bundle ID, referrer, quota) — a console fact: `needs-verification`.
- **Transport**: TLS verified (no trust-all `TrustManager`, no `badCertificateCallback => true`, no `rejectUnauthorized: false`, no `handler.proceed()`); pinning, if used, is implemented with backup pins and a rotation plan (see traps).
- **Debug and release hygiene**: release builds disable logging of sensitive data, `__DEV__`/`kDebugMode` gates do not hide production behaviour, minification/R8 on (obfuscation is hardening, not security), no test endpoints or hidden "dev menus" reachable in release, crash reporters scrub PII.
- **Backend trust**: price, entitlement, subscription state, role and feature flags are enforced on the server; licence/jailbreak/root/attestation results are advisory signals, never the only gate. The backend validates the same inputs as the client (C02, C11, C03).

### How to check
1. Identify the stack from the inventory: native Android, native iOS, React Native/Expo (JS bundle + `android/` + `ios/`), Flutter (Dart + platform folders), Capacitor/Cordova (web app in a WebView — then also apply C31).
2. **AndroidManifest.xml** (also merged manifests under `build/` if present): list every `<activity|service|receiver|provider>`; for each, note `exported`, intent-filters, `permission`. `<intent-filter>` without `android:exported` fails to build on target SDK ≥ 31 — if the manifest lacks it, the target SDK is old: note it. Grep `debuggable`, `allowBackup`, `usesCleartextTraffic`, `networkSecurityConfig`, `<permission`, `grantUriPermissions`, `<path-permission`, `android:sharedUserId`. Read `res/xml/network_security_config.xml` (`cleartextTrafficPermitted`, `<certificates src="user">`, `<pin-set>` expiration) and `res/xml/file_paths.xml` (`<root-path>` or `path="."` exposes everything).
3. **Code reached by exported components**: for each exported activity/service/receiver/provider read `onCreate`/`onStartCommand`/`onReceive`/`query`/`openFile` and the code that handles `getIntent()`, `getData()`, `getStringExtra`. Look for intent redirection (`startActivity(intent.getParcelableExtra("next"))`), file path built from an extra or URI (`../` in `ContentProvider.openFile` → path traversal, C25), SQL from `selection` (C04), `WebView.loadUrl(intent data)` (below), and privileged actions with no caller check.
4. **WebView**: grep `WebView`, `loadUrl`, `loadDataWithBaseURL`, `addJavascriptInterface`, `@JavascriptInterface`, `setJavaScriptEnabled`, `setAllowFileAccess`, `setAllowUniversalAccessFromFileURLs`, `setWebContentsDebuggingEnabled`, `shouldOverrideUrlLoading`, `onReceivedSslError`, `WKWebView`, `evaluateJavaScript`, `WKScriptMessageHandler`. A JS bridge is a finding only if some page the WebView can show is attacker-influenced (URL from intent/link, remote third-party content, a user-content page).
5. **iOS**: read `Info.plist` for `NSAppTransportSecurity`, `CFBundleURLTypes`, `LSApplicationQueriesSchemes`, `UIFileSharingEnabled`, `NSPhotoLibraryUsageDescription` and other permission strings (over-asking), and the `.entitlements` for `associated-domains`, `keychain-access-groups`, `com.apple.security.application-groups`. Read `application(_:open:options:)`, `scene(_:openURLContexts:)`, `application(_:continue:)` handlers as untrusted-input entry points. Grep `UserDefaults`, `kSecAttrAccessible`, `NSLog`, `print(` of tokens, `URLSession` delegates (`didReceive challenge`), `allowsArbitraryLoads`, `LAContext` (biometrics gate with only a boolean result and no Keychain binding is bypassable).
6. **Secrets in the bundle**: reuse C12 patterns on the whole tree including `android/app/src`, `ios/`, `lib/`, `app.json`, `eas.json`, `.env*`, `google-services.json`, `GoogleService-Info.plist`, `strings.xml`, `local.properties`, Gradle `buildConfigField`/`resValue`, `gradle.properties` signing passwords, `*.jks`/`*.keystore`/`*.p12`/`*.mobileprovision` committed to git. Firebase client configs (`google-services.json`, web config) are public identifiers; the finding is in the Firebase rules / API key restrictions (`needs-verification`) not the file itself.
7. **React Native / Expo**: grep `AsyncStorage.setItem` with token/key names, `react-native-config`/`dotenv` usage (values are embedded in the bundle), `__DEV__` branches, `CodePush`/OTA update setup (signing of updates), `Linking.addEventListener`/`Linking.getInitialURL` handlers, `WebView` `source={{ uri: …}}` with variables, `onShouldStartLoadWithRequest`, `originWhitelist={['*']}`, `javaScriptEnabled` + `injectedJavaScript`. The Hermes bytecode bundle is not protection: strings are recoverable.
8. **Flutter**: `shared_preferences` for credentials, `flutter_secure_storage` options (Android `encryptedSharedPreferences`), `MethodChannel`/`EventChannel` handlers on the native side (treat arguments as untrusted when the Dart side may be driven by deep links), `webview_flutter`/`flutter_inappwebview` settings, `HttpClient().badCertificateCallback`, `dio` `HttpClientAdapter` overrides, `kDebugMode`/`kReleaseMode` gates, obfuscation flags in the release script (`--obfuscate --split-debug-info`).
9. **Pinning review**: if `<pin-set>`, `CertificatePinner`, `TrustKit`, `http_certificate_pinning` or custom `SecTrust` code is present, check backup pins, expiry and that pinning is not the *only* control. Absent pinning is not a finding for most apps (see traps).
10. **Backend cross-check**: list the API calls the app makes, then verify with C02/C11 that each is authorized server-side without relying on client state (`isPremium`, `role`, `price` sent from the client).
11. **Dynamic/device checks** are out of scope for source review (no device, no running install); record anything requiring an emulator, MITM proxy or store-build inspection as `needs-verification` with the owner action.

### False-positive traps
- `android:exported="true"` on the launcher activity and on documented public deep-link activities is expected; the finding is the handler's input handling or a sensitive exported component without a permission.
- Firebase/Google client API keys, Sentry DSNs, analytics IDs and Stripe **publishable** keys are meant to be public. Report the *restriction* question, not "secret in app". Stripe secret keys (`sk_live_`), service-account JSON, AWS `AKIA…` with a secret, and admin tokens are real secrets (critical).
- `allowBackup="true"` is only a finding if sensitive data lives in the app sandbox *and* no `dataExtractionRules`/`fullBackupContent` excludes it; rate low. The default is `true`, so absence of the attribute equals true.
- `usesCleartextTraffic="true"` or ATS exceptions limited to `localhost`/`10.0.2.2` dev hosts in a debug source set are fine; check the flavour/build type that actually ships.
- `addJavascriptInterface` on a WebView that only loads bundled local assets or a first-party HTTPS origin with no user content is low-risk hardening.
- `AsyncStorage`/`SharedPreferences` for non-sensitive preferences (theme, onboarding flag) is fine; only credentials, tokens and personal data matter.
- Root/jailbreak/emulator/debugger detection that is missing: **not a finding** by itself. Present: it is hardening and can be bypassed by anyone with the binary; do not accept it as a replacement for server checks.
- Certificate pinning that is missing: hardening for high-risk apps (banking, health, enterprise), not a vulnerability. Pinning that is present and wrong (single pin, no rotation path, expired pin-set with `<pin-set expiration>` lapsed) can brick the app — report as reliability/hardening risk. Tell the owner the trade-off: pinning protects against a rogue CA or user-installed MITM but makes certificate rotation an app-release concern.
- Obfuscation/R8/Hermes "bytecode" is not secrecy. Missing obfuscation is `info`.
- A `debuggable=true` in `src/debug/AndroidManifest.xml` is expected; in `src/main` or a release variant it is a finding.
- Test/mock credentials in `androidTest`, `src/test`, `ios/*Tests`, Storybook, and fixtures: low unless they are real.

### Severity guide
- Live server-side secret (service-account key, `sk_live`, DB password, signing keystore with password) in the repository or app bundle: **critical–high** (C12 primary, cross-reference here); rotate.
- Exported component allowing an unauthenticated third-party app/link to perform a sensitive action, read private files (ContentProvider path traversal), or load attacker content into a WebView with a JS bridge: **high** (`vulnerability`). Name the attacker as "malicious app on the device" or "link clicked by victim".
- WebView with universal file access or `proceed()` on SSL errors, trust-all TLS manager, `NSAllowsArbitraryLoads` in a release app handling credentials: **high–medium**.
- Tokens in plain `SharedPreferences`/`UserDefaults`/`AsyncStorage`: **medium** (requires device compromise/backup extraction/physical access); **low** for short-lived non-refreshable tokens.
- `debuggable=true` in a release manifest: **medium–high** (attach debugger on any device, read data). `allowBackup`: **low**.
- Client-side only enforcement of price/entitlement/role confirmed against the API: **high–critical** under C02/C11 (primary there; reference here).
- Missing pinning/root detection/obfuscation: **info/low** `hardening`, never above low on its own.
- Deep link that triggers a state-changing action with no confirmation and no auth: **medium–high** depending on action.

### Fix patterns
**Android** — manifest and network config:
```xml
<application android:allowBackup="false"
             android:dataExtractionRules="@xml/data_extraction_rules"
             android:networkSecurityConfig="@xml/network_security_config"
             android:usesCleartextTraffic="false">
  <activity android:name=".ShareActivity" android:exported="false" />
  <receiver android:name=".SyncReceiver" android:exported="true"
            android:permission="com.example.permission.SYNC" />
</application>
<permission android:name="com.example.permission.SYNC" android:protectionLevel="signature" />
```
```xml
<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors><certificates src="system"/></trust-anchors>
  </base-config>
</network-security-config>
```
Secret storage (Kotlin): `EncryptedSharedPreferences.create(context, "secure", MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(), …)`; for tokens prefer Keystore-held keys with `setUserAuthenticationRequired(true)` for sensitive operations.

WebView (Kotlin):
```kotlin
webView.settings.apply { javaScriptEnabled = true; allowFileAccess = false
  allowFileAccessFromFileURLs = false; allowUniversalAccessFromFileURLs = false }
webView.webViewClient = object : WebViewClient() {
  override fun shouldOverrideUrlLoading(v: WebView, r: WebResourceRequest) =
      r.url.scheme != "https" || r.url.host !in ALLOWED_HOSTS   // true = block
  override fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) = h.cancel()
}
```
Deep link handler: parse with `Uri`, check scheme/host/path against an allow-list, treat query values as strings only, never concatenate into paths or SQL, require user confirmation for state changes, and ignore `intent.extras` redirections (`intent.getParcelableExtra<Intent>` → forbidden unless re-validated).

**iOS**: remove `NSAllowsArbitraryLoads`; use per-domain `NSExceptionDomains` only when unavoidable; store tokens with `SecItemAdd` and `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`; handle universal links by validating the host/path against a table; for pinning use `URLSessionDelegate` with `SecTrustEvaluateWithError` plus pins for the current and next key.

**React Native / Expo**: swap `AsyncStorage` for `expo-secure-store` / `react-native-keychain` for tokens; treat `process.env`/`Config.*` as public; verify OTA updates are code-signed; allow-list WebView hosts with `originWhitelist` and `onShouldStartLoadWithRequest`.

**Flutter**: `flutter_secure_storage` with `AndroidOptions(encryptedSharedPreferences: true)`; remove `badCertificateCallback`; build releases with `--obfuscate --split-debug-info=…`; validate `MethodChannel` arguments on the native side.

**Server side** (mandatory companion fix): move entitlement/price/role logic to the API; verify purchase receipts server-side (Play Developer API / App Store Server API); issue short-lived access tokens with refresh rotation; consider platform attestation (Play Integrity, App Attest) as an additional *signal* with graceful failure — never the sole control.

---

## C35 Desktop apps & local IPC

**Applies when** the repository contains: Electron (`electron` or `electron-builder`/`electron-forge` in `package.json`, `main.js`/`main.ts`, `preload.*`, `forge.config.*`), Tauri (`tauri.conf.json`, `src-tauri/`, `Cargo.toml` with `tauri`), NW.js, a .NET desktop app (WPF/WinForms/MAUI: `*.csproj` with `UseWPF`/`UseWindowsForms`), Qt/GTK/Cocoa apps, a CLI/daemon/agent that opens a **local listener** (loopback HTTP/WebSocket/gRPC, Unix socket, named pipe), a browser extension's native-messaging host, or an installer/updater. Web-only or mobile-only: `not-applicable` ("no desktop runtime or local listener found"). Many web backends also bind local ports for admin/debug; only treat those here when the service is a *user-machine* helper, agent or desktop companion.

### Pass criteria
- **Electron renderer isolation**: `contextIsolation: true` (default since 12), `nodeIntegration: false` (default), `sandbox: true` (default since 20), `webSecurity` not disabled, `allowRunningInsecureContent` not set, `enableRemoteModule` absent, `nodeIntegrationInSubFrames`/`InWorker` false, `webviewTag` off unless needed. No `--no-sandbox`, `--disable-web-security`, or `--ignore-certificate-errors` Chromium switches.
- **Preload surface**: `contextBridge.exposeInMainWorld` exposes small, named, purpose-specific functions with typed arguments — never `ipcRenderer`, `require`, `process`, `fs`, or a generic `send(channel, …)`/`invoke(channel, …)` pass-through.
- **IPC handlers (`ipcMain.handle/on`)**: each handler is authorised as if it were an HTTP endpoint — check `event.senderFrame.url`/origin (or `event.sender` identity) against the app's own origin, validate and bound every argument, never pass renderer-supplied strings to `child_process`, `fs` paths, `shell.openExternal`, `app.relaunch`, or SQL without validation and allow-listing. Handlers that read or write files confine paths to an app directory (C25).
- **Navigation & content**: `webContents.setWindowOpenHandler` denies or routes external windows; `will-navigate` (and `will-redirect`) prevent navigation away from the app origin; remote content, if any, loads over HTTPS in a window **without** a preload or Node access; `shell.openExternal` is called only after parsing the URL and allowing `https:` (and `mailto:` if needed) — never `file:`, `smb:`, `ms-msdt:`, custom schemes, or unvalidated strings; a strict CSP (`default-src 'self'`; no `unsafe-eval`; no remote scripts) is set via meta tag or `session.defaultSession.webRequest.onHeadersReceived`; custom protocols (`protocol.handle`) normalise paths and confine them to the app resources directory; permission requests are handled via `setPermissionRequestHandler` with deny-by-default.
- **Tauri**: capabilities/allowlist grant the minimum commands; `fs`/`shell`/`http` scopes are specific directories/URLs/commands, not `**` or `$HOME/**`; `csp` set (not `null`); `dangerousRemoteDomainIpcAccess` absent; `#[tauri::command]` functions validate their arguments and do not call `Command::new` with renderer-controlled strings; `withGlobalTauri` off unless needed.
- **Local servers (loopback HTTP/WS/gRPC)**: bind to `127.0.0.1`/`::1`, not `0.0.0.0`; authenticate every request with a per-install random token (header or first message) and not just "it is localhost"; validate the `Origin`/`Host` headers (defends browser drive-by and **DNS rebinding**: a malicious website resolving its own domain to `127.0.0.1`); no wildcard CORS; no state-changing GETs; WebSocket upgrade checks `Origin`; no JSON-RPC that executes arbitrary commands or reads arbitrary files; port is not fixed in a way another local user can pre-bind it (fail closed if bind fails).
- **Local IPC endpoints**: Unix sockets live in a private directory (`0700`) with socket mode `0600`/`0660`, not `/tmp` with world-writable mode; Windows named pipes carry an explicit ACL (current user / specific group) and `PIPE_REJECT_REMOTE_CLIENTS`; the server verifies the peer (`SO_PEERCRED`/`getpeereid`/`GetNamedPipeClientProcessId`, token impersonation checks) when privilege differs; privileged helpers (root/SYSTEM services) validate every request as untrusted input from any local user.
- **URL protocol handlers / file associations**: the app treats `myapp://…` arguments and the file opened via association as hostile input: parse structurally, allow-list actions, never pass the raw string to a shell, `shell.openExternal`, or file APIs; on Windows, quote/escape command-line args (a handler registered as `"app.exe" "%1"` plus unsanitised `--flag` injection in the URL is classic argument injection); single-instance handlers (`second-instance`, `open-url`) apply the same checks.
- **Auto-update**: updates are fetched over HTTPS, signature or code-signing verified before install (electron-updater `verifyUpdateCodeSignature` on, Squirrel, Sparkle EdDSA key, Tauri updater `pubkey`), the feed URL is fixed in code (not user-overridable), downgrades are refused (`allowDowngrade: false`), the update manifest carries a hash/signature and is not just HTTPS-trusted, and the signing key is not in the repository.
- **Credentials**: tokens and secrets are stored in the OS keychain (Keychain, Credential Manager/DPAPI, libsecret — e.g. `keytar`, `safeStorage` in Electron, `tauri-plugin-stronghold`/keyring), not plaintext JSON/`electron-store`/SQLite/registry; logs and crash reports do not contain tokens; config files holding secrets have `0600` permissions.
- **Library loading / install paths**: native libraries and helper executables are loaded by absolute path from the install directory; on Windows `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | …)`/`LoadLibraryEx` flags used; the installer places privileged binaries in admin-only directories (not user-writable `%LOCALAPPDATA%` for a service running as SYSTEM); `PATH` is not used to locate privileged helpers; no unquoted service paths.

### How to check
1. Detect the runtime from the inventory. For Electron, read **every** `new BrowserWindow(` / `new BrowserView(` / `WebContentsView` and `<webview>` — the `webPreferences` of each window matters, not just the main one; also `session.fromPartition`, `app.commandLine.appendSwitch`, `protocol.register*`/`protocol.handle`, `setWindowOpenHandler`, `will-navigate`, `shell.openExternal`, `loadURL`, `loadFile`, `ipcMain.*`, `webContents.send`, `app.setAsDefaultProtocolClient`, `app.on('open-url'|'second-instance')`, `autoUpdater`, `contextBridge`, `electron.remote`/`@electron/remote`.
2. Trace the **XSS-to-RCE chain** for Electron: can any page content be influenced by an attacker (remote URL, Markdown/HTML rendering of user or network data, message/chat content, `webview`, `dangerouslySetInnerHTML`, `innerHTML` of fetched content, deep link params)? If yes and either `nodeIntegration` is true, `contextIsolation` is false, or the preload exposes a powerful API → code execution on the user's machine. If the app renders only its own bundled UI with strict CSP, the same flags are hardening gaps (`medium`), not remote code execution.
3. For each `ipcMain` handler and each `contextBridge`-exposed function, build a small table: channel, who can call (any frame? any origin?), argument types, what it touches (fs/exec/network/db), validation present. Handlers with fs/exec access and no validation are the findings.
4. For local servers: grep `listen(`, `createServer`, `app.listen`, `http.Server`, `WebSocketServer`, `uvicorn.run`, `serve(`, `TcpListener::bind`, `net.Listen`, `0.0.0.0`, `INADDR_ANY`, `Access-Control-Allow-Origin`, `cors(`, `allow_origins`, `/shutdown`, `/exec`, `/eval`, `/file`, `/open`, `/run`. Look at the auth: a hard-coded token compiled in is not per-install; a token printed in logs readable by others is weak. Check whether `Host`/`Origin` are validated. Dynamic probing, if the user wants it, is allowed only against a localhost instance the user started (see DYNAMIC.md) and only with their consent.
5. Sockets/pipes: grep `unix:`, `.sock`, `AF_UNIX`, `net.createServer().listen(path)`, `chmod`, `umask`, `CreateNamedPipe`, `NamedPipeServerStream`, `PipeSecurity`, `\\.\pipe\`, `mkfifo`, `XPC`/`NSXPCListener` (`setCodeSigningRequirement`), `AF_VSOCK`, `D-Bus` policy files.
6. Protocol handlers & file associations: `CFBundleURLTypes`, `CFBundleDocumentTypes`, Windows registry keys in installer scripts (`.nsi`, `.wxs`, `package.json` `build.protocols`/`fileAssociations`), `.desktop` `MimeType`/`x-scheme-handler`, then read the argument handling.
7. Auto-update: `electron-builder` `publish` block (`provider`, `url` HTTPS?), `autoUpdater.setFeedURL`, `verifyUpdateCodeSignature`, `allowDowngrade`, `allowPrerelease`, `latest.yml` handling, Sparkle `SUFeedURL`/`SUPublicEDKey`, Tauri `updater.pubkey`/`endpoints`, Squirrel; check the signing config in CI references secrets (not literals) — release workflow review overlaps C33.
8. Credentials at rest: grep `electron-store`, `conf`, `localStorage` in the main/preload, `writeFileSync(.*(token|password|credentials))`, `keytar`, `safeStorage`, registry writes, `os.homedir()` config files.
9. Windows search-path: grep `LoadLibrary`, `LoadLibraryEx`, `SetDllDirectory`, `CreateProcess` with unquoted path or `NULL` application name, `ShellExecute`, `WinExec`, `system(`; macOS `dlopen`, `DYLD_`, entitlements `com.apple.security.cs.allow-dyld-environment-variables`/`disable-library-validation`; Linux `RPATH`/`RUNPATH` containing `.` or `$ORIGIN` in setuid/privileged binaries.
10. Items that need a real machine (code-signing of the shipped build, Gatekeeper/SmartScreen behaviour, installed ACLs on `%ProgramData%`) → `needs-verification` with the owner command (`codesign -dv --verbose=4 App.app`, `Get-AuthenticodeSignature .\app.exe`, `icacls "C:\Program Files\App"`).

### False-positive traps
- `nodeIntegration: true` in a window that **only** loads local, bundled, trusted HTML (no remote content, no user-rendered HTML, no webview) is a hardening gap, not RCE; rate medium and say so. With any remote/user-influenced content it is critical.
- `contextIsolation: false` together with `nodeIntegration: false` and no preload is not by itself dangerous — the dangerous pairings are with a preload that exposes APIs, or with untrusted content.
- `ipcRenderer` imported in the preload and used inside narrow wrapper functions is the recommended pattern; only the raw object or generic channel pass-through is a finding.
- `shell.openExternal(url)` where `url` is a literal constant or has already passed `new URL(...)` and an `https:` allow-list is fine.
- A server bound to `0.0.0.0` inside a Docker container (C32) is normal; it is a C35 finding only for a desktop/agent app that runs directly on the user's machine.
- Loopback listeners used for OAuth redirect (`http://127.0.0.1:port/callback`, RFC 8252) are standard: check that `state` is verified, the port is ephemeral, the server shuts down after one request, and PKCE is used. Do not report the listener itself.
- `Access-Control-Allow-Origin: *` on a loopback endpoint that returns only public/non-sensitive information and performs no actions is low; with cookies/tokens/actions it is high.
- `app.setAsDefaultProtocolClient` alone is not a flaw; the handler logic is the review target.
- Update feeds served over HTTPS with verified signatures are fine even if the manifest is hosted on a generic CDN; HTTPS with no signature verification is a finding only when the update host or CDN compromise is plausible (it usually is: **medium–high**, since the update is code execution on all users).
- Dev-mode flags (`if (!app.isPackaged) …`, `process.env.NODE_ENV === 'development'`) that open devtools or load `http://localhost:3000` are expected; check they cannot be flipped in packaged builds.

### Severity guide
- Renderer with Node access (or powerful preload API) plus attacker-influenced content (remote page, rendered user content, deep-link params): **critical** (RCE on every user running the app).
- IPC handler exposing file read/write or command execution to any frame, reachable from a page that can show third-party content: **high**; if only the app's own bundled UI can call it and XSS is absent: **medium** `hardening`.
- Local HTTP/WS service with command/file capability, no auth, or wildcard CORS/missing Origin check (drive-by from any website, DNS rebinding): **high** (any website the user visits can drive the machine). Unauthenticated read of non-sensitive status: **low**.
- Named pipe / Unix socket to a privileged helper with weak ACL: **high** (local privilege escalation) — attacker: "any local user".
- Update channel without signature verification or over HTTP: **high** (`vulnerability` if exploitable by an on-path/CDN attacker; combine with proof of absent verification). Missing downgrade protection: **medium**.
- Plaintext credentials/tokens in app data: **medium** (local access needed; **high** if the file is world-readable on a shared machine); OS-keychain recommended.
- Custom protocol argument injection reaching `shell`/exec: **high–critical**; reaching only `openExternal` of arbitrary URL: **medium–high** (e.g. `file:`/UNC → NTLM leak or program launch on Windows).
- DLL/dylib search-path hijack in a user-writable location for a normal-privileged app: **low–medium** (attacker already has write access to the app directory, often equals same user); for a SYSTEM/root service or installer: **high**.
- Chromium switches `--no-sandbox` / `--disable-web-security` shipped in production: **medium–high** (turns an XSS or renderer bug into much more).
- Missing CSP in an Electron app that renders only trusted content: **low–medium** hardening.

### Fix patterns
**Electron window and preload**
```js
const win = new BrowserWindow({
  webPreferences: {
    preload: path.join(__dirname, 'preload.js'),
    contextIsolation: true, nodeIntegration: false, sandbox: true,
    webSecurity: true, allowRunningInsecureContent: false,
  },
});
win.webContents.setWindowOpenHandler(({ url }) => {
  if (isAllowedExternal(url)) shell.openExternal(url);
  return { action: 'deny' };
});
win.webContents.on('will-navigate', (e, url) => { if (new URL(url).origin !== APP_ORIGIN) e.preventDefault(); });

function isAllowedExternal(u) { try { return ['https:', 'mailto:'].includes(new URL(u).protocol); } catch { return false; } }
```
```js
// preload.js — narrow, named API
contextBridge.exposeInMainWorld('api', {
  openDocument: () => ipcRenderer.invoke('doc:open'),
  saveDocument: (id, text) => ipcRenderer.invoke('doc:save', String(id), String(text)),
});
// main.js — validate sender and arguments
ipcMain.handle('doc:save', (event, id, text) => {
  if (new URL(event.senderFrame.url).origin !== APP_ORIGIN) throw new Error('forbidden');
  if (!/^[a-z0-9-]{1,64}$/.test(id) || text.length > 5_000_000) throw new Error('bad args');
  return saveInsideDocsDir(id, text);
});
```
CSP: `session.defaultSession.webRequest.onHeadersReceived((d, cb) => cb({ responseHeaders: { ...d.responseHeaders, 'Content-Security-Policy': ["default-src 'self'; script-src 'self'; object-src 'none'"] } }))`.

**Tauri**: reduce `capabilities/*.json` to specific `permissions`, scope `fs` to `$APPDATA/**`, set a real `csp`, and validate command arguments in Rust (`#[tauri::command] fn open(path: String) -> Result<…>` → canonicalise and `starts_with(app_dir)`).

**Local server**
```js
const TOKEN = crypto.randomBytes(32).toString('hex');           // per run/install, stored 0600 or passed to the UI via IPC
server.listen(port, '127.0.0.1');
app.use((req, res, next) => {
  const host = req.headers.host?.split(':')[0];
  if (!['127.0.0.1', 'localhost'].includes(host)) return res.sendStatus(403);       // DNS rebinding
  if (req.headers.origin && req.headers.origin !== APP_ORIGIN) return res.sendStatus(403);
  const sent = Buffer.from(req.headers['x-app-token'] ?? '');
  if (sent.length !== TOKEN.length || !crypto.timingSafeEqual(sent, Buffer.from(TOKEN))) return res.sendStatus(401);
  next();
});
```
**Sockets/pipes**: create the socket under `$XDG_RUNTIME_DIR` or a `0700` directory, `chmod 0600`, check peer credentials; on Windows set `PipeSecurity` to the current user and `PipeOptions.CurrentUserOnly`.

**Updater**: `autoUpdater.setFeedURL({ provider: 'github' | url: 'https://…' })`, leave `verifyUpdateCodeSignature` true, `allowDowngrade: false`; sign releases in CI with the key held in the secret store (not the repository) — verify the key is not committed (C12).

**Credentials**: `safeStorage.encryptString(token)` (Electron) or `keytar.setPassword('app', account, token)`; delete plaintext copies and rotate tokens that have already been written to disk in plaintext.

**Windows loading**: call `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR)` at startup; use `LoadLibraryExW(absolutePath, NULL, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)`; quote service/executable paths; install privileged components under `Program Files` with admin-only ACLs.

---

## C36 Memory safety & native code

**Applies when** the repository contains C/C++/Objective-C sources (`*.c`, `*.cc`, `*.cpp`, `*.cxx`, `*.h`, `*.hpp`, `*.m`, `*.mm`) outside vendored third-party directories; `CMakeLists.txt`, `Makefile`, `meson.build`, `BUILD.bazel`, `configure.ac`, `*.vcxproj`; Rust with `unsafe` (`grep -rn "unsafe" --include=*.rs`) or `extern "C"` FFI, `build.rs` that compiles C; Go with `import "C"` (cgo) or `unsafe`; native Node addons (`binding.gyp`, `node-gyp`, `napi.h`, `node_api.h`, `*.node`), Python C extensions/Cython (`setup.py` `ext_modules`, `*.pyx`, `PyArg_Parse*`), JNI (`native` methods, `*.so` loaded by `System.loadLibrary`), `ctypes`/`cffi`/WebAssembly modules compiled from C; or firmware/embedded sources. Pure managed-language code (JS/TS, Python, Java, Go without cgo/unsafe, Ruby, PHP, C#, safe Rust) with no native extension: `not-applicable` ("no memory-unsafe code or native extension in the repository"). Vendored libraries (`third_party/`, `vendor/`, `deps/`) are inventory items for C33 (version/CVE), not hunted line by line unless modified.

### Pass criteria
- **Bounds**: every copy, format, read and index operation into a fixed or allocated buffer is bounded by the **destination** capacity, with the length derived from validated input, not from attacker-supplied counts alone. No `gets`, no `strcpy`/`strcat`/`sprintf`/`vsprintf` on data of non-constant length; `strncpy` is checked for missing termination; `memcpy`/`memmove` length is checked against both source and destination sizes.
- **Integer safety**: size arithmetic (`count * size`, `a + b`, `len - hdr`) is checked for overflow/underflow before allocation, indexing or copying; signed/unsigned and width conversions (`int` ↔ `size_t`, 64-bit lengths into 32-bit fields) are explicit and validated; `calloc`/`reallocarray`/`__builtin_mul_overflow` (or Rust `checked_*`) used.
- **Format strings**: `printf`-family and `syslog` calls use a constant format string; user data is an argument, never the format.
- **Lifetime**: every allocation has one clear owner; pointers are not used after `free`/`realloc`/container modification/move; error and early-return paths free exactly once and null the pointer; callbacks and threads cannot outlive the object they reference; reference counts are atomic where shared. Prefer RAII/smart pointers (`std::unique_ptr`, `std::vector`, `std::string`, `std::span`), `std::string_view` only with lifetime clarity.
- **Initialisation**: buffers and structs sent over a trust boundary (network, disk, IPC, syscall) are zeroed or fully written; padding is zeroed when serialised; no use of uninitialised stack/heap data.
- **Parsers for untrusted binary data** (images, archives, fonts, protocol frames, file headers, serialisation formats) validate magic, version, declared lengths, counts and offsets against the real remaining input size; limit recursion/nesting and total allocation; reject rather than "repair" malformed input; never trust length fields from the same untrusted stream.
- **Unsafe Rust**: `unsafe` blocks are small, each has a `// SAFETY:` comment naming the invariant; `from_raw_parts`, `get_unchecked`, `transmute`, `set_len`, `MaybeUninit::assume_init` invariants are enforced by the caller path; `unsafe impl Send/Sync` are justified; FFI functions validate null/length from C; `#![forbid(unsafe_code)]` where no unsafe is needed; `static mut` avoided.
- **Go**: `unsafe.Pointer` conversions respect the six allowed patterns; cgo code frees C allocations (`C.free`) and does not retain Go pointers in C; `C.GoBytes` copies; no `reflect.SliceHeader` arithmetic.
- **Native bindings** (Node-API, JNI, CPython C-API, ctypes): argument types and lengths checked on both sides; buffers from the host language are not retained after the call returns; reference counts correct (`Py_INCREF/DECREF`, `napi_ref`); GIL/thread rules respected; errors cleaned up on every path.
- **Build hardening** (native binaries distributed to users or exposed to untrusted input): `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2` (or `=3`) with optimisation, `-fPIE -pie`, `-Wl,-z,relro,-z,now`, `-Wl,-z,noexecstack`, `-fstack-clash-protection`, `-fcf-protection` on x86, `-Wformat -Wformat-security -Werror=format-security`, `-Wall -Wextra`; Windows `/GS /DYNAMICBASE /NXCOMPAT /guard:cf`; CI builds with sanitisers in a test job. Security-relevant compiler warnings are not silenced with `-w` / `-Wno-…`.
- **Testing**: parsers have unit tests including truncated/oversized/zero-length inputs; fuzz targets exist for each externally-reachable parser (libFuzzer/AFL++/`cargo-fuzz`/Go native fuzz) and run in CI or on a schedule; sanitiser runs (ASan+UBSan) are part of CI.

### How to check
1. **Map the untrusted-bytes entry points**: network reads (`recv`, `read`, `fread`, `Stream::read`), file loads, IPC, command-line/env, deserialisers, plugin loaders, `ioctl`/syscall handlers, JNI/N-API/CPython entry points, WASM imports. Rank by who can supply the data (remote unauthenticated > authenticated user > local user > developer-only).
2. **Signal sweep (deterministic first)** — grep these in first-party native code:
   - Copies and formats: `gets(`, `strcpy(`, `strcat(`, `sprintf(`, `vsprintf(`, `scanf("%s"`, `strncpy(` (termination), `strlen(` used to size a copy, `memcpy(`/`memmove(` with a length from input, `alloca(`/VLAs sized by input, `read(…, sizeof x + n)`.
   - Size arithmetic: `malloc(n * sizeof…)`, `new T[n]`, `realloc(p, a + b)`, `(int)len`, `(uint16_t)`, `-1` sentinels converted to `size_t`, `size_t x = a - b`.
   - Format strings: `printf(var)`, `fprintf(f, var)`, `syslog(prio, var)`, `snprintf(buf, n, var)`.
   - Lifetime: `free(` followed by later use, `delete` in destructors plus raw pointer members, `realloc` result assigned to the same pointer (leak and UAF on failure), iterator use after `push_back/erase`, returning pointers to stack/`c_str()` temporaries, double `free` on `goto cleanup` paths, thread entry with pointers to locals.
   - Uninitialised: `malloc` (vs `calloc`) then partial fill then send/write; structs with padding written whole.
   - Rust: `unsafe`, `from_raw_parts`, `from_utf8_unchecked`, `get_unchecked`, `transmute`, `set_len`, `MaybeUninit`, `ptr::copy`, `extern "C"`, `#[no_mangle]`, `static mut`, `unsafe impl`.
   - Go: `unsafe.`, `import "C"`, `C.CString` without `C.free`.
   - Bindings: `PyArg_ParseTuple` with `s#`/`y#`/`w*` length handling, `Py_buffer` not released, `napi_get_buffer_info` retained past the call, JNI `GetByteArrayElements` without `Release*`.
3. **Read parsers end to end** and build the table that matters: for each length/offset/count field → *where it comes from → what it is checked against → what it later sizes or indexes*. Most native bugs are one row in this table that disagrees (check uses elements, copy uses bytes; check before `+ header`, copy after).
4. **Build flags**: read `CMakeLists.txt`, `Makefile`, `meson.build`, Bazel, `build.rs`, Gradle `externalNativeBuild`, Xcode settings, `.vcxproj`. Compare with the pass list; look for `-fno-stack-protector`, `-D_FORTIFY_SOURCE=0`, `-z execstack`, `-no-pie`, `-Wl,-z,norelro`, `/GS-`, `-w`, `-Wno-format-security`. If a built artefact exists in the repository or build dir, inspect it with read-only tools when installed: `checksec --file=bin`, `readelf -lW bin`, `hardening-check bin`, `llvm-readelf`, `dumpbin /headers` (they read the file; they do not run it).
5. **Compiler diagnostics (do not run the target's build scripts on the host)**: building the project executes `configure`/`build.rs`/`make` targets and plugins from the repository, i.e. target code — apply SANDBOX.md. Inside the sandbox (or with consent) with an already installed compiler: compile with `-Wall -Wextra -Wformat=2 -Wconversion -Wshadow -fanalyzer` (GCC ≥ 10) or `clang --analyze` / `clang-tidy` (`clang-analyzer-*`, `bugprone-*`, `cert-*`); Rust: `cargo clippy` (reads and compiles; `build.rs` runs, so sandbox) and `cargo geiger` for unsafe counts when installed. Static analysers that only parse (cppcheck, `semgrep --config p/c`, `clang-tidy` on a `compile_commands.json`) run on the host.
6. **Sanitiser and fuzz runs — sandbox only, and only if the toolchain is already present.** Rules:
   - Check `scripts/sandbox.mjs detect` first. No Docker and no user consent → do not build or run anything; the finding stays `needs-verification` with the exact commands the owner can run.
   - Use only toolchains that already exist in the sandbox image (`clang`, `gcc`, `cargo` + `cargo-fuzz`, `go` ≥ 1.18, AFL++ if installed). Do not download compilers, crates or corpora silently; ask first (a download is a user decision, SANDBOX.md).
   - Always `--network none`, scratch directory, memory/cpu/pids limits, **bounded time** (e.g. 60–300 s per target, `-max_total_time=120`, `-rss_limit_mb=2048`, `-timeout=5`), never against a deployed or shared service, never send crafted inputs to a real network endpoint. The fuzzer drives an in-process function with bytes — it does not touch anything else.
   - Prefer **existing** fuzz targets and test corpora in the repository (`fuzz/`, `fuzzers/`, `oss-fuzz/`, `tests/corpus`, `*_fuzzer.cc`, `LLVMFuzzerTestOneInput`, `fuzz_target!`, `func Fuzz…(f *testing.F)`) before writing new ones. If the project already runs under OSS-Fuzz, say so and point at its dashboard as an owner check (`needs-verification`).
   - Commands (inside the sandbox):
     ```bash
     # C/C++ with an existing libFuzzer target
     clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer fuzz/parse_fuzzer.cc src/parse.c -Isrc -o /tmp/parse_fuzz
     mkdir -p /tmp/corpus && cp tests/samples/* /tmp/corpus/ 2>/dev/null
     /tmp/parse_fuzz /tmp/corpus -max_total_time=120 -timeout=5 -rss_limit_mb=2048 -artifact_prefix=/tmp/crash-
     # Plain test suite under sanitisers
     cmake -S . -B /tmp/b -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g" && cmake --build /tmp/b && ctest --test-dir /tmp/b
     # Rust
     cargo +nightly fuzz run <target> -- -max_total_time=120      # needs nightly + cargo-fuzz installed
     RUSTFLAGS="-Zsanitizer=address" cargo +nightly test --target x86_64-unknown-linux-gnu
     # Go
     go test -fuzz=FuzzParse -fuzztime=60s ./pkg/parser   ;   go test -race ./...
     ```
   - ASan: out-of-bounds, use-after-free, double free, stack/heap overflow, leaks. UBSan: signed overflow, shifts, misaligned/NULL access, bad enum/bool. MSan (clang, instrumented dependencies): uninitialised reads. TSan: data races. Valgrind (`valgrind --error-exitcode=1`) when sanitiser builds are impractical and the binary already exists.
   - Record in the finding the exact command, the input (hex or file name; keep inputs tiny), the sanitiser report's top frames, the build flags, and the sanitiser's blind spots (asm, custom allocators, intra-object overflow, uninstrumented dependencies). A sanitiser hit proves a defect only when the input shape is **reachable from the real entry point** (confirm with the caller chain); a crash in a fuzz harness that bypasses the real validation layer is `likely`, not `confirmed`.
   - Do not develop exploits. Stop at the violated invariant and the observable effect (invalid read/write, use-after-free, abort). No heap-grooming, no shellcode, no mitigation bypass.
7. **Minimal harness for a parsing function** (when no fuzz target exists and the toolchain does): write it in the scratch copy, never in the user's tree unless the user wants it kept.
   ```c
   // fuzz_parse.c — libFuzzer entry point; one function under test, no I/O, no globals leaked between runs
   #include <stdint.h>
   #include <stddef.h>
   #include "parse.h"                       /* int parse_message(const uint8_t *buf, size_t len, struct msg *out); */
   int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
     struct msg m;
     if (parse_message(data, size, &m) == 0) msg_free(&m);   /* free what the API allocates, so leaks are real findings */
     return 0;
   }
   ```
   ```rust
   // fuzz/fuzz_targets/parse.rs  (cargo fuzz init; cargo fuzz add parse)
   #![no_main]
   use libfuzzer_sys::fuzz_target;
   fuzz_target!(|data: &[u8]| { let _ = mycrate::parse(data); });
   ```
   ```go
   func FuzzParse(f *testing.F) {
       f.Add([]byte("seed")); f.Fuzz(func(t *testing.T, b []byte) { _, _ = Parse(b) })
   }
   ```
   Keep the harness faithful: call the same entry the real code calls after its framing/length checks, seed with valid samples from tests, add a dictionary for text formats (`-dict=`), and note anything the harness stubs out. A crash found only because the harness skips a real length check is a harness artefact.
8. If the toolchain is missing or no sandbox is available: finish by reading, mark the control `partial` or `needs-verification`, and put the commands from step 6 in the report's `needs_verification` so the owner can run them. Do not claim "no memory-safety issues" without having read the parsers.
9. Classify reachability **honestly**: the same overflow is critical when reached by an unauthenticated network packet, high when reached by a file the user is tricked into opening, and low when it needs a developer-supplied config file or command-line argument from an already-trusted local user (and not a setuid binary or a privileged helper).

### False-positive traps
- `strcpy(dst, "literal")`, `strcpy` where the destination is provably larger than the source's maximum (constant-sized source), or `sprintf` with only bounded `%d`/`%c` into an oversized buffer: low-priority `hardening` (prefer `snprintf`), not a vulnerability.
- `printf(msg)` where `msg` is a string literal macro or constant is fine; `printf(var)` where `var` is attacker-influenced is the bug. Check data flow.
- `unsafe` Rust is not a vulnerability: it is an audit boundary. Count it, read each block, and report only an unmet invariant. Many crates use `unsafe` for FFI, SIMD or `from_utf8_unchecked` after validation.
- `malloc(n * sizeof(T))` with `n` bounded by a prior check (e.g. `if (n > MAX_ITEMS) return`) and `MAX_ITEMS * sizeof(T) < SIZE_MAX` is safe; confirm the cap exists before reporting.
- `-Wno-…` flags for noisy third-party headers or generated code are usually benign; flag only security-relevant suppressions (`-Wno-format-security`, `-Wno-stringop-overflow` on first-party code).
- Missing `-fPIE`, FORTIFY or RELRO in a developer tool/test harness that is never shipped or exposed: `info`; in a shipped network daemon, setuid binary or privileged helper: `medium` hardening (they raise exploit cost but are not bugs).
- A crash on malformed input in a **trusted-local, single-user** CLI (the invoker owns the input) is a robustness bug, not a security finding. The same crash in a server or in a library that other services feed untrusted bytes is a DoS finding.
- Sanitiser findings inside test/fuzz harness code, in vendored third-party code you did not modify (route to C33), or caused by the sandbox itself (read-only FS, no network) are not findings in the first-party code.
- Rust panics (`unwrap`, index out of range, integer overflow in debug) are memory-safe aborts. They are availability issues (C29) depending on the process model (a panic in a worker thread kills the process only if `panic = "abort"`), not memory corruption.
- Go slices/maps race conditions without `unsafe` are reliability/C22 issues, not memory corruption (Go's memory safety only breaks with `unsafe`, cgo or data races on multi-word values like interfaces/slices).
- A "possible use-after-free" without a feasible sequence of calls reaching it: `needs-verification` with the missing fact, not `confirmed`.

### Severity guide
- Memory corruption (out-of-bounds write, use-after-free, double free, type confusion) reachable from **unauthenticated network input** or a widely-shared file format to a service or setuid/privileged component: **critical**; the realistic effect is remote code execution or privilege escalation. Reachable from authenticated users or from a document/archive/media file the victim opens: **high**. State the attacker and the input path.
- Out-of-bounds **read** / information disclosure (Heartbleed-style, uninitialised memory sent to clients): **high** when it can leak secrets or heap contents to a remote party; **medium** when limited to small, non-sensitive or local data.
- Integer overflow leading to a short allocation + copy: same as the memory corruption it enables; an overflow with no memory effect (wrong total, loop count) is **low–medium** by consequence.
- Format-string with attacker-controlled format: **high–critical** (read/write primitives). Constant-format misuse (e.g. missing `%s` with a fixed string): info.
- Crash-only (null deref, assertion, unbounded recursion, stack exhaustion, fuzz-found abort, `unwrap` on input) reachable by a **remote unauthenticated** client against a shared service: **medium** (availability, C29); by an authenticated tenant against a multi-tenant service: **medium–high**; by a local user/own-input: **low**.
- Missing compiler/linker hardening on shipped native code: **low–medium** `hardening`, never higher than the bugs it fails to mitigate. Absence of fuzzing for a parser of untrusted data: **low** `missing-control`; for a widely-exposed parser with no tests at all: **medium**.
- Unsafe code without comments or tests but with no demonstrated violation: **info/low** `hardening`.
- Memory-safety suspicions you could not reproduce or prove reachable: report as `needs-verification` (`kind: vulnerability`, `confidence: needs-verification`) with the bounded command to confirm; never inflate to confirmed from a grep match.

### Fix patterns
- **Bounded copy and format**
  ```c
  /* before */ strcpy(buf, name); sprintf(out, "%s:%d", host, port);
  /* after  */ if (strlen(name) >= sizeof buf) return -1; memcpy(buf, name, strlen(name) + 1);
               int n = snprintf(out, sizeof out, "%s:%d", host, port); if (n < 0 || (size_t)n >= sizeof out) return -1;
  ```
  Or move to `std::string`/`std::vector`/`std::span`, `strlcpy` where available, Rust slices, or Go slices.
- **Checked size arithmetic**
  ```c
  size_t bytes; if (__builtin_mul_overflow(count, sizeof *items, &bytes)) return -1;
  items = malloc(bytes);       /* or: calloc(count, sizeof *items); reallocarray(p, count, sizeof *p) */
  ```
  Parser framing: `if (len > remaining || off > total - len) return ERR_TRUNCATED;` — compare using subtraction on the side that cannot underflow.
- **Format string**: `printf("%s", msg)`, `syslog(LOG_ERR, "%s", msg)`; enable `-Werror=format-security`.
- **Lifetime**: single-exit cleanup with `goto out` that frees once; null after free; RAII wrappers; `std::unique_ptr`; in Rust restrict `unsafe` to a tiny module exposing a safe API and add `// SAFETY:` comments; replace `from_raw_parts` with slice indexing where the length is known; replace `transmute` with `from_le_bytes`/`bytemuck` checked casts.
- **Initialisation**: `calloc`/`memset` before filling structures that will be sent; `= {0}` for structs; zero padding explicitly when serialising.
- **Hardening flags** (CMake)
  ```cmake
  add_compile_options(-O2 -Wall -Wextra -Wformat -Wformat-security -Werror=format-security
                      -fstack-protector-strong -fstack-clash-protection -D_FORTIFY_SOURCE=2 -fPIE)
  add_link_options(-pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack)
  ```
- **Tests**: add a regression test with the minimised crashing input from the finding, check it into `tests/`, run the sanitiser build in CI (`-fsanitize=address,undefined`), and add the fuzz target to a scheduled CI job; keep the fuzz corpus small and committed only if it contains no real data.
- **Language-level**: for new parsers of untrusted data recommend a memory-safe implementation (Rust, Go, or a managed language) or sandboxing/privilege-separating the parser (seccomp, `pledge`/`unveil`, separate unprivileged process, WASM) as a design hardening — an owner decision, not a drive-by rewrite.
- **Verification after a fix**: re-run the same sanitiser/fuzz command in the sandbox for the same bounded time on the minimised input and the existing corpus; record `fix.run_verified` only if it actually ran (SANDBOX.md). If it could not run, say "not run-verified" and list the owner command.
