# Electron (and Tauri)

Framework-level companion to **C35** in [platform.md](../controls/platform.md) (control-level checks: local IPC, installers, auto-update, local servers). Also feeds C05/C31 (renderer XSS becomes native code execution when Node is reachable), C17 (Electron is a bundled browser; its version is the dependency), C33 (update and signing integrity) and C12 (secrets in the ASAR). Run the official checklist mentally against every `BrowserWindow`: the question is always "if an attacker gets script running in this renderer, what native capability do they reach?"

## Defaults by version (do not report when the version guarantees them)
| Setting | Safe default since | Report when |
|---|---|---|
| `nodeIntegration: false` | Electron 5 | `nodeIntegration: true`, or `nodeIntegrationInWorker/SubFrames: true` |
| `contextIsolation: true` | Electron 12 | `contextIsolation: false` (explicit), or Electron < 12 and unset |
| `sandbox: true` for renderers | Electron 20 | `sandbox: false`, or Electron < 20 with preload using Node and untrusted content |
| `webSecurity: true` | always | `webSecurity: false` (disables same-origin policy) |
| `allowRunningInsecureContent: false` | always | `true` |
| `enableRemoteModule` / `@electron/remote` | removed in 14; library is opt-in | `@electron/remote` with `require('@electron/remote/main').enable(wc)` on windows loading remote content |
| `experimentalFeatures`, `nodeIntegration` in `<webview>`, `webviewTag: true` | `webviewTag` false by default since 5 | `webviewTag: true` (use `WebContentsView`/iframe plus CSP) |
| `contextIsolation` + `nodeIntegration:true` together | n/a | still unsafe: Node is reachable in the renderer |
| ASAR integrity, fuses | opt-in | see Fuses |

Check the installed version in package-lock (`electron` devDependency) and `process.versions.electron`: unsupported majors (Electron supports only the latest three stable majors, roughly 8 months each) miss Chromium security fixes (C17). Chromium CVEs are the main risk of loading remote content.

## BrowserWindow / webPreferences review
Grep `new BrowserWindow(`, `new BrowserView(`, `new WebContentsView(`, `webPreferences`. For each window record: what it loads (local file, `http://localhost`, remote URL, user-supplied URL), `nodeIntegration`, `contextIsolation`, `sandbox`, `preload`, `webSecurity`, `allowRunningInsecureContent`, `enableBlinkFeatures`, `webviewTag`, `nodeIntegrationInSubFrames`. A window with `nodeIntegration: true` loading only bundled static HTML with no user content is still a latent RCE (any XSS, C05, becomes code execution): report as medium-high with the dependency on content, not critical, unless remote or user content reaches it.

## Preload and contextBridge (C35/C03)
- Expose **narrow, purpose-specific functions**, never generic primitives:
  - bad: `exposeInMainWorld('api', { invoke: (ch, ...a) => ipcRenderer.invoke(ch, ...a) })`, `ipcRenderer` itself, `require`, `fs`, `child_process`, `shell`, `process.env`, `send(channel, data)` with a caller-chosen channel.
  - good: `exposeInMainWorld('app', { openDocument: (id) => ipcRenderer.invoke('doc:open', String(id)) })`.
- `ipcRenderer.on(channel, (event, ...)=>cb(event, ...))` leaks the `event` object (with `sender`) to the page: strip it (`cb(...args)`) and return an unsubscribe.
- Preload with `sandbox: false` has full Node: treat preload code as privileged and keep it tiny. `contextBridge` copies values; never expose functions that take callbacks from the page and call them with privileged objects.
- Never `window.x = ...` in preload when `contextIsolation: false` (page can override).

## ipcMain handlers (C35/C03/C02)
Every `ipcMain.handle`/`ipcMain.on`/`ipcMain.handleOnce` is an attack surface equal to an HTTP endpoint exposed to every page, frame and compromised renderer.
- **Validate every argument** (type, range, length, allowlist) with zod/ajv; never pass arguments to `fs`, `child_process`, `shell`, `exec`, SQL, `dialog` or `require` unchecked. Paths: resolve and confine to an app-owned directory (C25) or prefer the native `dialog.showOpenDialog` in the main process and keep the chosen path server-side.
- **Verify the sender**: `if (!isTrustedSender(event.senderFrame)) throw` using `new URL(event.senderFrame.url).origin` or `event.senderFrame.url` equals the app's own `file:`/custom-protocol origin; `event.sender.getURL()` can be stale for subframes, prefer `senderFrame` (Electron 22+; and check `event.senderFrame.parent === null` when only top frames are trusted). Windows that may load remote content must not share a channel set with privileged windows.
- Grep for `ipcMain.handle('run'|'exec'|'shell'|'fs:|'readFile'|'writeFile'|'open-external'|'eval'` and generic handlers dispatching `handlers[channel](...)`, `webContents.executeJavaScript(arg)`, `eval`/`new Function` with args, `shell.openPath(arg)`, `app.relaunch({ args })` with args.
- `ipcMain.on` with `event.reply` or `event.returnValue` (sendSync) blocks the main process and is easier to abuse; prefer `handle`.

## Navigation, windows, external URLs (C35/C31/C05)
- Set, for every `webContents` (use `app.on('web-contents-created', (_, wc) => { ... })`):
  ```js
  wc.setWindowOpenHandler(({ url }) => {
    if (isAllowedExternal(url)) shell.openExternal(url)   // https allowlist only
    return { action: 'deny' }
  })
  wc.on('will-navigate', (e, url) => { if (new URL(url).origin !== APP_ORIGIN) e.preventDefault() })
  wc.on('will-redirect', /* same check */)
  wc.session.setPermissionRequestHandler((wc, permission, cb, details) => cb(false))
  ```
  Missing handlers on a window that renders user or remote content (chat messages, markdown, email, links) is the common real finding: link click leads to in-app navigation to attacker page inside a privileged window.
- **`shell.openExternal(url)`** with unvalidated input is a known RCE/NTLM-leak/file-opening vector (`file:`, `smb:`, `ms-msdt:`, `search-ms:`, custom handlers, `\\host\share`): parse with `new URL`, allow only `https:` (optionally `mailto:`) and an optional host allowlist. Also `shell.openPath(p)`, `shell.showItemInFolder`.
- `loadURL(userInput)` or `loadFile` with user-controlled path; `BrowserWindow.loadURL('http://...')` (plain HTTP remote content: any network attacker gets the renderer); `<webview src>`; `<iframe>` of third-party content with the app origin's capabilities.
- Loading remote content in a window with a preload exposing capabilities requires a strict origin check inside each exposed handler (main side) because preload code runs for whatever the window loads. Prefer a bundled UI plus API calls, and open remote sites in the system browser.

## Custom protocols and file access (C25/C35)
`protocol.handle('app', (req) => ...)` (Electron 25+; older `registerFileProtocol`/`registerStringProtocol`/`interceptFileProtocol`/`registerHttpProtocol` are deprecated): resolve the requested path against a fixed root and reject `..`/absolute paths (`path.normalize` then `startsWith(root + path.sep)`; with `net.fetch(pathToFileURL(p))` a missing check serves any local file). `protocol.registerSchemesAsPrivileged` with `bypassCSP: true`, `secure`, `corsEnabled`, `supportFetchAPI` grants power: flag `bypassCSP`. `file://` app origins share one origin: any local HTML opened in the window can read other local files, so prefer a custom `app://` scheme. `app.setAsDefaultProtocolClient('myapp')` plus `open-url` (macOS) / `second-instance` argv (Windows/Linux) are external input: validate the URL, never treat it as a command (deep-link drive-by, C34-style; C35).

## CSP for the renderer (C15/C31)
Set a CSP on every page. `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; connect-src 'self' https://api.example.com">` or via `session.defaultSession.webRequest.onHeadersReceived`. `'unsafe-inline'`/`'unsafe-eval'` in `script-src` (and the dev-server relaxed policy shipped to production) downgrade it; Electron prints a console warning for it ("Insecure Content-Security-Policy"). A CSP is defense in depth that matters more here than on the web since XSS can reach Node via a bug in IPC.

## Permissions (C35)
`session.setPermissionRequestHandler((wc, permission, cb, details) => ...)` and `setPermissionCheckHandler`, `setDevicePermissionHandler`: default allows many permissions for any origin. Allowlist by `details.requestingUrl` origin and permission (`media`, `geolocation`, `notifications`, `clipboard-read`, `openExternal`, `fullscreen`, `display-capture`); deny by default.

## Secrets and local data (C12/C26/C35)
- `safeStorage.encryptString(...)` (Keychain / DPAPI / libsecret; check `safeStorage.isEncryptionAvailable()` and note `getSelectedStorageBackend() === 'basic_text'` on Linux without a keyring means no real protection) for tokens; `keytar` (archived) or `@napi-rs/keyring` for OS credential stores. Flag tokens in `electron-store`/`localStorage`/plain JSON in `app.getPath('userData')`, `electron-store` `encryptionKey` hardcoded (obfuscation only), secrets in `.env` bundled into the ASAR (ASAR is readable with `npx asar extract`; everything in it is public, C12), `process.env` API keys in main bundled by webpack `DefinePlugin`.
- Logging with `electron-log` of tokens/PII (C16); crash reporters (`crashReporter.start({ uploadToServer })`) uploading to a non-controlled URL; `userData` directory permissions on shared machines.

## Auto-update and signing (C33/C35)
- **electron-updater** (electron-builder): `publish` URL must be HTTPS; Windows verifies Authenticode (`publisherName` pinned in `win.publisherName`, Windows code signing certificate in CI), macOS requires a signed and notarized app (Squirrel.Mac checks the signature; `hardenedRuntime`, entitlements without `com.apple.security.cs.disable-library-validation`/`allow-unsigned-executable-memory` unless needed), Linux AppImage/deb has **no signature verification by default**: use signed `latest-linux.yml` hashes at minimum (sha512 in the yml comes from the same server, so it is integrity only; serve over TLS from a controlled bucket). Flags: `autoUpdater.setFeedURL('http://...')`, `allowDowngrade: true`, `allowPrerelease` on production, `verifyUpdateCodeSignature` overridden to return null, update server writable by many (S3 bucket with public write, C32), `forceDevUpdateConfig` shipped, `GH_TOKEN`/`GITHUB_TOKEN` embedded in `app-update.yml` (`private: true` repos), certificate password in repo.
- `Squirrel.Windows` (`update-electron-app`) uses the same checks; `electron-forge` makers: verify signing config exists in `forge.config`.
- `electron-builder.yml`/package.json `build`: `mac.identity: null` or `win.sign` disabled in release, `asar: false` (no tamper protection; not a vulnerability per se), `files` globs shipping `.env`/`*.pem`/tests/source maps, `extraResources` with secrets. CI: signing secrets stored as CI secrets, release branch protected (C20/C33).

## Fuses and ASAR integrity (C35/C33)
`@electron/fuses` flips binary switches at package time (`flipFuses(electronPath, { version: FuseVersion.V1, [FuseV1Options.RunAsNode]: false, [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false, [FuseV1Options.EnableNodeCliInspectArguments]: false, [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true, [FuseV1Options.OnlyLoadAppFromAsar]: true, [FuseV1Options.EnableCookieEncryption]: true, [FuseV1Options.GrantFileProtocolExtraPrivileges]: false })`, also via `@electron-forge/plugin-fuses`). Defaults are all permissive: `RunAsNode` lets anyone run the app executable as plain Node (`ELECTRON_RUN_AS_NODE=1`), which turns a signed binary into a code-execution LOLBin and bypasses app-level checks; `EnableNodeCliInspectArguments` lets `--inspect` attach; `NODE_OPTIONS` env var is honored unless disabled. Missing fuses is a hardening finding (low-medium; higher if the app has elevated privileges or ships a privileged helper); ASAR integrity (macOS/Windows) detects tampering with `app.asar` only together with signing. Check `electron-builder`'s `electronFuses` option too. A packaged app checked for fuses: `npx @electron/fuses read --app path/to/App`.

## Local servers and drive-by (C35/C07/C23)
Apps that start an HTTP/WebSocket server (`app.listen`, `http.createServer`, `ws`, a bundled sidecar like `python -m http.server`, a local gRPC/API for CLI integration): bind `127.0.0.1` explicitly (not `0.0.0.0`/default `::`), require an unguessable per-launch token (random at startup, passed to the renderer via IPC), validate `Origin` and `Host` (blocks DNS rebinding and browser drive-by from any website to `http://localhost:PORT`, including WebSocket which ignores CORS), no wildcard `Access-Control-Allow-Origin` with credentials, no endpoints that read files, run commands or open URLs. Named pipes/Unix sockets: restrict permissions. Debug ports: `--remote-debugging-port`, `--inspect` in packaged builds (fuse above), `app.commandLine.appendSwitch('remote-debugging-port')`.

## Common false positives
- `nodeIntegration: true` with `contextIsolation: false` in a hidden utility/background window that loads only bundled code and never navigates or renders external data (note, low).
- `shell.openExternal` on hardcoded `https://` constants or after an `https:` allowlist check.
- `webSecurity: false` only under `NODE_ENV === 'development'` (verify it cannot be set in release).
- `'unsafe-inline'` for `style-src` only; `unsafe-eval` in a dev-server config not shipped.
- `ipcMain.handle` for non-sensitive getters (version, platform) with no arguments.
- Missing `will-navigate` in an app with a single bundled window and no links or user content.
- `file://` loading of the bundled `index.html` via `loadFile` with `sandbox: true`, `contextIsolation: true`.
- `electron-store` for non-sensitive preferences.

## Fix snippets
```js
const win = new BrowserWindow({
  webPreferences: {
    preload: path.join(__dirname, 'preload.js'),
    contextIsolation: true, sandbox: true, nodeIntegration: false,
    webSecurity: true, allowRunningInsecureContent: false, webviewTag: false,
  },
})

// preload.js
const { contextBridge, ipcRenderer } = require('electron')
contextBridge.exposeInMainWorld('app', {
  openDocument: (id) => ipcRenderer.invoke('doc:open', Number(id)),
  onUpdate: (cb) => {
    const h = (_e, v) => cb(v)
    ipcRenderer.on('update:status', h)
    return () => ipcRenderer.removeListener('update:status', h)
  },
})

// main.js
const trusted = (frame) => frame && new URL(frame.url).origin === APP_ORIGIN   // e.g. 'app://main'
ipcMain.handle('doc:open', async (event, id) => {
  if (!trusted(event.senderFrame)) throw new Error('forbidden')
  if (!Number.isInteger(id) || id < 1) throw new Error('bad id')
  return openDocumentById(id)            // path comes from the DB, not from the renderer
})

function safeExternal(raw) {
  try { const u = new URL(raw); return u.protocol === 'https:' && HOSTS.has(u.hostname) } catch { return false }
}

protocol.handle('app', (req) => {
  const rel = decodeURIComponent(new URL(req.url).pathname)
  const p = path.normalize(path.join(ROOT, rel))
  if (!p.startsWith(ROOT + path.sep)) return new Response('forbidden', { status: 403 })
  return net.fetch(pathToFileURL(p).toString())
})
```
```js
// forge.config.js / build script
const { flipFuses, FuseVersion, FuseV1Options } = require('@electron/fuses')
await flipFuses(electronBinary, {
  version: FuseVersion.V1,
  [FuseV1Options.RunAsNode]: false,
  [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
  [FuseV1Options.EnableNodeCliInspectArguments]: false,
  [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
  [FuseV1Options.OnlyLoadAppFromAsar]: true,
})
```

## Tauri (v1 and v2)
- **Capabilities / permissions (v2)**: `src-tauri/capabilities/*.json` list per-window `permissions`; flag `core:default` plus broad plugins (`shell:allow-execute`, `shell:allow-open` with unrestricted regex, `fs:allow-read-file`/`fs:default` with `$HOME/**` or `**` scope, `http:default` with `**` URL scope, `process:allow-exit`/`allow-restart`, `opener` unrestricted) and `windows: ["*"]`. Scope fs and shell commands to explicit paths and fixed argument validators (`"args": [{ "validator": "\\S+" }]` is too loose). Remote URL capabilities (`remote: { urls: [...] }`) hand IPC to a website: keep tiny. v1: `tauri.conf.json` `allowlist` (`all: true`, `fs.scope: ["**"]`, `shell.open` regex, `http.scope`, `protocol.assetScope: ["**"]`, `dangerousRemoteDomainIpcAccess`).
- **Commands**: every `#[tauri::command]` is callable from the webview: validate arguments, check the calling window (`window.label()`/`webview.url()`), return only needed data, no raw SQL/path/command strings, `tauri::command` with `async fn` taking `PathBuf` from the frontend needs confinement (C25).
- **Isolation pattern**: `app.security.pattern: { use: "isolation" }` in v2 conf (and v1 `tauri > pattern`) sandboxes IPC through an isolation iframe with a hook for validating messages; recommended when the frontend uses many third-party npm packages.
- **CSP**: `app.security.csp` (v2) / `tauri.security.csp` (v1) must not be `null`; avoid `unsafe-inline`/`unsafe-eval`; `dangerousDisableAssetCspModification` and `devCsp` leaking; `freezePrototype: true`; `assetProtocol.scope`.
- **Updater**: `plugins.updater.pubkey` must be set (minisign public key; the private key in CI secrets with a password), `endpoints` HTTPS, `dangerousInsecureTransportProtocol` false; keep signing key out of the repo. Platform code signing (macOS notarization, Windows Authenticode) separately.
- **Misc**: `withGlobalTauri: true` exposes `window.__TAURI__` to every script on the page (XSS gets it all); `devUrl` http only in dev; sidecar `externalBin` binaries trusted and signed; Rust-side `unsafe` and native deps for C36; `cargo audit`/`cargo deny` and `npm audit` for C17.
- Tauri uses the system WebView (WebView2/WKWebView/WebKitGTK), so patching depends on the OS; Electron bundles Chromium, so patching depends on the app's release cadence.
