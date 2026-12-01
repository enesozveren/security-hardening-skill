# Mobile: React Native, Expo, Flutter, Android (Kotlin/Java), iOS (Swift)

Framework-level companion to **C34** in [platform.md](../controls/platform.md). Manifest, Info.plist, ATS, backup flags, exported components and signing rules live there; this guide covers what each framework stores, ships and exposes, and where its idioms hide the problem. The golden rule for every stack: **the app binary is public and the device is attacker-controlled**. Anything shipped (keys, flags, role checks) is readable, and any client-side check is bypassable, so authorization must be enforced by the backend (C02/C11).

## Secure storage (C12/C21/C34)
| Stack | Safe for tokens/secrets | Not safe (plaintext, backed up, readable on rooted device) |
|---|---|---|
| React Native | `react-native-keychain` (Keychain / Keystore), `expo-secure-store`, `react-native-sensitive-info`, MMKV **with** an encryption key held in Keychain | `@react-native-async-storage/async-storage`, plain MMKV, `localStorage` polyfills, redux-persist to AsyncStorage |
| Expo | `expo-secure-store` (2 KB value soft limit on some platforms) | AsyncStorage, `expo-file-system` documents dir, `SecureStore` options `keychainAccessible: ALWAYS` |
| Flutter | `flutter_secure_storage` (Keychain; Android Keystore-wrapped; v10 moves off deprecated EncryptedSharedPreferences) | `shared_preferences`, Hive/Isar/sqflite unencrypted, files in app docs dir |
| Android | `EncryptedSharedPreferences`/Jetpack Security (deprecated, still acceptable), DataStore + Tink/Keystore key, Keystore-backed keys | `SharedPreferences` MODE_PRIVATE with tokens (fine against other apps, readable with backup/root), `MODE_WORLD_READABLE`, external storage, SQLite unencrypted for PII, logs |
| iOS | Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (or `AfterFirstUnlock...` for background work) | `UserDefaults`, plist files, Core Data/SQLite unprotected, pasteboard, `NSLog` |

Sinks: `AsyncStorage.setItem('token'|'jwt'|'refresh'|'password'`, `prefs.setString('token'`, `UserDefaults.standard.set(token`, `getSharedPreferences(...).putString("token"`, `Log.d/print/NSLog/console.log` of tokens, Android `android:allowBackup="true"` / iOS keychain items without `ThisDeviceOnly` (migrate to new devices via backup). Keychain data survives app uninstall on iOS: wipe on first launch if the app expects a clean state. Short-lived access tokens plus refresh in secure storage; clear on logout (C21).

## Config and secrets bundled in the app (C12)
Everything compiled into the app is public: `react-native-config` / `.env` (read at build time, lands in the JS bundle or BuildConfig), Expo `extra` in `app.json`/`app.config.js` and `EXPO_PUBLIC_*` env vars (inlined into the bundle by design), Flutter `--dart-define` / `--dart-define-from-file` / `envied` (obfuscation is not secrecy), Android `buildConfigField` and `strings.xml`, iOS Info.plist and `.xcconfig` values. Report as C12 only secrets with server-side authority: private API keys (Stripe `sk_`, OpenAI, AWS secret, service-role keys such as Supabase `service_role`, Firebase admin SDK JSON, signing keys, DB URLs, third-party client secrets for OAuth). Public-by-design identifiers are not findings: Firebase web config (`google-services.json` API key restricted by bundle/SHA), Stripe `pk_`, Sentry DSN, Maps keys (check they are restricted), OAuth client ids. Move secrets to the backend and proxy the call; use a backend token exchange for third-party APIs. `git ls-files` for `google-services.json`, `GoogleService-Info.plist`, `.env`, `*.keystore`, `*.jks`, `key.properties`, `*.p12`, `*.mobileprovision`, `eas.json` with inline secrets.

## Deep links and app links (C34)
Any app or web page can fire your scheme URL, so treat link parameters as untrusted input.
- **Universal/App Links** (https, verified via `apple-app-site-association` / `assetlinks.json`) beat custom schemes (`myapp://`, hijackable by another app registering the same scheme). Flag auth/OAuth callbacks and payment flows on custom schemes (use PKCE and app links; C01).
- React Native: `Linking.addEventListener('url', ...)` / `Linking.getInitialURL()`; React Navigation `linking.config` and `prefixes`; expo-router file routes are all deep-linkable (`app/(admin)/...` is reachable by URL, so guard screens with auth checks in `_layout`). Params from `useLocalSearchParams` are strings controlled by the sender: validate before API calls, `WebView source={{ uri: params.url }}`, `router.push(params.redirect)` (open redirect into arbitrary screens), file paths, and "action" parameters (`myapp://transfer?to=..&amount=..` must show confirmation and require auth, C22).
- Flutter: `go_router` `redirect`/`GoRoute path: '/pay/:id'` with `state.uri.queryParameters`, `app_links`/`uni_links` streams: validate and authorize per route; do not skip the auth redirect for deep-linked routes.
- Android: `intent-filter` with `<data android:scheme>` and `exported`, `getIntent().getData()`/`intent.getStringExtra` into WebView `loadUrl`, `startActivity(intent.getParcelableExtra(...))` (intent redirection), `PendingIntent` without `FLAG_IMMUTABLE`; `autoVerify="true"` on app links.
- iOS: `application(_:open:options:)`, `onOpenURL`, `NSUserActivity` continuation, `CFBundleURLSchemes`, Associated Domains entitlement; validate host and path, never forward into `WKWebView` unchecked.

## WebView (C05/C31/C34)
- **react-native-webview**: `originWhitelist={['*']}` (default) allows any scheme including `file:`/`intent:`; set `['https://app.example.com']` and enforce navigation with `onShouldStartLoadWithRequest` (origin allowlist; the whitelist alone does not constrain redirects). `javaScriptEnabled` only if needed; `injectedJavaScript`/`injectedJavaScriptBeforeContentLoaded` with interpolated user data is XSS (use `JSON.stringify`); `onMessage` handlers receive attacker-controllable strings if the page is remote: check `event.nativeEvent.url` origin and validate the message schema; never expose tokens via `postMessage` to unverified origins; `allowFileAccess`, `allowUniversalAccessFromFileURLs`, `allowFileAccessFromFileURLs`, `mixedContentMode="always"`, `setSupportMultipleWindows`, `source={{ html: userString }}` with `baseUrl` of a trusted origin; `javaScriptCanOpenWindowsAutomatically`.
- **webview_flutter**: `JavaScriptMode.unrestricted` plus `addJavaScriptChannel` (a bridge to Dart: validate messages, allowlist origins), `NavigationDelegate.onNavigationRequest` returning `NavigationDecision.navigate` for everything, `loadRequest(Uri.parse(userInput))`, `loadHtmlString`. `flutter_inappwebview` has the same switches (`allowUniversalAccessFromFileURLs`, `JavaScriptHandler`).
- **Android native**: `setJavaScriptEnabled(true)` with `addJavascriptInterface` (only `@JavascriptInterface` methods are exposed since API 17, but the page is then trusted code: remote or user content makes this RCE-like), `setAllowFileAccess`, `setAllowUniversalAccessFromFileURLs`, `setAllowFileAccessFromFileURLs`, `setMixedContentMode(MIXED_CONTENT_ALWAYS_ALLOW)`, `onReceivedSslError { handler.proceed() }` (TLS bypass, C08), `WebView.setWebContentsDebuggingEnabled(true)` in release.
- **iOS**: `WKWebView` `WKScriptMessageHandler` validating `message.frameInfo.securityOrigin`, `allowFileAccessFromFileURLs` via KVC, `decidePolicyFor navigationAction` allowlist, `UIWebView` (removed; must not exist), `SFSafariViewController`/`ASWebAuthenticationSession` for OAuth rather than an embedded WebView (C01).
- Prefer Custom Tabs / `SFSafariViewController` for third-party pages.

## Network security and pinning (C08/C34)
Cleartext rules are in platform.md (`usesCleartextTraffic`, `network_security_config.xml` `cleartextTrafficPermitted`, user-CA `<certificates src="user"/>` outside debug-overrides, iOS `NSAllowsArbitraryLoads`). Stack traps: `badCertificateCallback = (cert, host, port) => true` or `HttpOverrides.global = MyHttpOverrides()` accepting all certs (Flutter); RN `fetch` is fine but `react-native-ssl-pinning` misconfigured, `NODE_TLS_REJECT_UNAUTHORIZED=0` in an RN/Expo dev script leaking into release; OkHttp `TrustManager` that trusts all, `HostnameVerifier { _, _ -> true }`; iOS `URLSessionDelegate` calling `completionHandler(.useCredential, URLCredential(trust:))` without evaluating the trust. **Pinning is hardening, not a baseline requirement**: libraries are `react-native-ssl-public-key-pinning`/`react-native-ssl-pinning`, `network_security_config` `<pin-set>` (with a backup pin and `expiration`), OkHttp `CertificatePinner`, `TrustKit`/`URLSession` delegate, `http_certificate_pinning` / `dio` custom `SecurityContext` (Flutter). Pin public keys (SPKI), include a backup pin, and plan rotation, otherwise a cert change bricks the app. Missing pinning is low/informational and never a reason to downgrade the other TLS findings.

## OTA updates and release integrity (C33)
- **Expo Updates (EAS Update)**: enable **code signing** (`updates.codeSigningCertificate` + `codeSigningMetadata` in app.json, private key kept in CI/secrets); pin `updates.url` to your project, set `runtimeVersion` policy so JS cannot run against incompatible native code, use channels/branches per environment (a `production` channel that any contributor can publish to is a supply chain path, C33), `updates.checkAutomatically`, avoid `fallbackToCacheTimeout` abuse; EAS tokens (`EXPO_TOKEN`) scoped and stored as CI secrets. `expo-dev-client`/dev menu must not ship in release builds.
- **CodePush / App Center** (retired in 2025; self-hosted forks or `react-native-code-push` with a custom server): deployment keys are not secrets of high value but the **signing key** matters: `code-push release-react --privateKeyPath` with `CodePushPublicKey` in Info.plist/strings.xml; no signature verification means whoever controls the server or deployment can push code. Flag unsigned OTA and HTTP update endpoints.
- Flutter has no official OTA (Shorebird patches: check signing and `shorebird.yaml` app id handling). Native apps: Play Integrity/App Attest usage is hardening for backend trust.
- Release pipeline: signing keystore/p12 and Play/App Store credentials in CI secrets, not repo; `fastlane` `match` repo private and encrypted; reproducible lockfiles (`package-lock.json`/`yarn.lock`/`pubspec.lock`/`Podfile.lock`/`gradle.lockfile`), `npm audit`, `flutter pub outdated`, OWASP dependency-check/`gradle dependencyUpdates`, `pod outdated`; `postinstall` scripts in RN dependencies; Podfile/Gradle `maven { url 'http://...' }` or unpinned `jitpack`/git dependencies (C33/C17).

## Release build flags (C34/C14)
- Android: `android:debuggable="true"` or `buildTypes.release.debuggable true`, `minifyEnabled false`/`isMinifyEnabled = false` and `shrinkResources` (R8/ProGuard are hardening; keep `-keep` rules narrow), `android:allowBackup`, `usesCleartextTraffic`, `android:testOnly`, `WebView.setWebContentsDebuggingEnabled`, `BuildConfig.DEBUG` toggles that disable auth/pinning, `Log.*` with sensitive values (strip with `-assumenosideeffects`).
- React Native: Hermes enabled (bytecode, not secrecy); source maps (`index.android.bundle.map`, `sourcemap-output`) uploaded to Sentry/EAS but not shipped inside the app or public bucket; `__DEV__` branches that bypass auth; dev menu / Flipper / Reactotron / `react-native-debugger` off in release; `console.log` stripped with `babel-plugin-transform-remove-console`.
- Flutter: `flutter build --release --obfuscate --split-debug-info=build/symbols` (hardening; the symbols directory is not public); `kDebugMode` gates; `debugShowCheckedModeBanner`; no `print` of secrets; do not ship `flutter run` debug builds.
- iOS: `get-task-allow` entitlement true in release (debuggable), `Debug` configuration shipped, `NSAppTransportSecurity` exceptions, `-ObjC` symbol stripping (`STRIP_INSTALLED_PRODUCT = YES`), embedded `.mobileprovision`/test certs. Root/jailbreak detection and anti-tamper are hardening only; do not score a missing one above informational/low.

## Push notifications and message payloads (C34/C27)
Push payloads (FCM `data`, APNs `userInfo`) and SMS/MMS/inbound intents are **untrusted hints**: do not treat a push as proof of server state or authority (only a trigger to refetch from the authenticated API). Flag handlers that: navigate to a URL in the payload (`data.url`, `click_action`) without allowlist, perform actions (approve, transfer, delete) directly from payload fields, render payload HTML in a WebView, write payload content to storage/path, or put PII/OTP/tokens in the notification body (visible on lock screen, stored by the OS; use `mutable-content` to fetch content). FCM server keys (legacy `AAAA...`) or service-account JSON in the app = C12. Topic subscription names derived from client input leak or cross-subscribe (C30). Lock-screen visibility: `setVisibility(VISIBILITY_PRIVATE)`.

## Biometric authentication done right (C01/C34)
A biometric prompt that returns `true` is a **boolean the attacker can hook** (Frida) and proves nothing to the server.
- Android: `BiometricPrompt.authenticate(promptInfo, CryptoObject(cipher))` where the Keystore key is created with `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`, `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` so the key is unusable without the biometric; use `BIOMETRIC_STRONG` (not weak/`DEVICE_CREDENTIAL` unless intended). Flag `onAuthenticationSucceeded` that just sets `isAuthed = true`/navigates.
- iOS: Keychain item with `SecAccessControlCreateWithFlags(... .biometryCurrentSet / .userPresence ...)` and `kSecUseOperationPrompt`, so release of the secret requires the biometric; bare `LAContext.evaluatePolicy` returning `success` and then reading an unprotected token is the weak pattern.
- RN/Expo/Flutter: `expo-local-authentication`, `react-native-biometrics`, `local_auth` return booleans: acceptable only as a UI gate in front of a secret protected by secure storage with biometric access control (`react-native-keychain` `accessControl: BIOMETRY_CURRENT_SET`, `SecureStore` `requireAuthentication: true`, `flutter_secure_storage` `IOSOptions(accessControlFlags)`/`AndroidOptions` with biometric key) or a server-verified signature (key pair in Keystore, server verifies a signed challenge). Fall back paths (PIN stored in prefs, "skip biometrics" flag) must not downgrade silently.

## Backend trust: client checks are not authorization (C02/C11/C22)
Flag as a backend finding (with the client code as supporting evidence) when the app: hides admin/premium UI by `user.role === 'admin'` or `isPremium` from local state while the API accepts the call; sends `userId`/`accountId` in the request body or path and the server trusts it; validates price, discount, quantity or entitlement only in the app; gates features on a local `isSubscribed` flag (verify receipts server-side with Apple/Google; client-only IAP checks are bypassable); relies on root/jailbreak, emulator or "genuine app" checks for access control; trusts `X-App-Version`/`User-Agent`. Use the app only to enumerate API endpoints, then assess the server (or note the server source is out of scope and say so). Play Integrity / App Attest / DeviceCheck attestations are only meaningful verified on the server.

## Tools (use if installed, else record not run)
`mobsf` (MobSF static analysis of APK/IPA/source; local only, never upload a client's app to a public instance without consent), `apkleaks -f app.apk` (URLs, keys, endpoints), `apktool d` / `jadx` (decompile to check `debuggable`, strings), `aapt dump badging`, `npx expo-doctor`, `npm audit`, `flutter pub outdated`, `dart pub deps`, `semgrep --config p/mobsfscan` (`mobsfscan` source scanner), `trufflehog`/`gitleaks` for repo secrets, `plutil -p Info.plist`. Findings that need a built artifact or a device are `not-assessed` when none is available; static source review of manifests and config is still C34 evidence.

## Common false positives
- Firebase `google-services.json`/`GoogleService-Info.plist` keys, Stripe publishable keys, Sentry DSNs, Maps keys with application restrictions, OAuth client ids: public by design.
- `AsyncStorage`/`SharedPreferences`/`UserDefaults` holding UI preferences, theme, onboarding flags, cached non-sensitive content.
- `usesCleartextTraffic`/ATS exceptions for `localhost`/`10.0.2.2` in debug-only manifests or `debug-overrides`.
- `__DEV__`/`kDebugMode`/`BuildConfig.DEBUG` branches that are stripped from release (verify they are not inverted).
- `originWhitelist={['*']}` on a WebView that loads only bundled local HTML with no bridge (still check `allowFileAccess`).
- Biometric prompts used purely as an app-lock UI convenience in front of already-protected storage.
- Missing certificate pinning or root detection: hardening, informational.
- Exported `MainActivity` with the launcher intent-filter (required).

## Fix snippets
```ts
// React Native / Expo: tokens in secure storage with device-bound accessibility
import * as SecureStore from 'expo-secure-store'
await SecureStore.setItemAsync('refresh_token', token, {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
  requireAuthentication: false, // true to require biometrics/PIN per read
})

// WebView allowlist
<WebView
  source={{ uri: 'https://app.example.com/help' }}
  originWhitelist={['https://app.example.com']}
  onShouldStartLoadWithRequest={(r) => new URL(r.url).origin === 'https://app.example.com'}
  javaScriptEnabled
  allowFileAccess={false}
  mixedContentMode="never"
/>

// Deep link validation
const ALLOWED = new Set(['product', 'order'])
function handleUrl(raw: string) {
  const u = new URL(raw)
  const id = u.searchParams.get('id') ?? ''
  if (!ALLOWED.has(u.hostname) || !/^\d{1,12}$/.test(id)) return
  router.push({ pathname: `/${u.hostname}/[id]`, params: { id } })
}
```
```dart
// Flutter
const storage = FlutterSecureStorage(
  iOptions: IOSOptions(accessibility: KeychainAccessibility.unlocked_this_device),
);
await storage.write(key: 'refresh_token', value: token);

controller.setNavigationDelegate(NavigationDelegate(
  onNavigationRequest: (r) => Uri.parse(r.url).host == 'app.example.com'
      ? NavigationDecision.navigate : NavigationDecision.prevent,
));
```
```kotlin
// Android: biometric-bound key
val spec = KeyGenParameterSpec.Builder("auth_key", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .setUserAuthenticationRequired(true)
    .setInvalidatedByBiometricEnrollment(true)
    .build()
// biometricPrompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
```
```swift
// iOS: Keychain item gated by biometrics
let access = SecAccessControlCreateWithFlags(nil,
    kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil)
```
