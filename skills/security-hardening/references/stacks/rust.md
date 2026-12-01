# Rust: axum, actix-web, rocket, warp

## Built-in defaults
Safe out of the box (do not report unless bypassed):
- Memory safety in safe Rust: no buffer overflows, use-after-free or data races (C36 applies only to `unsafe`, FFI, and C dependencies).
- Typed extractors (`Json<T>`, `Query<T>`, `Path<T>`, `Form<T>`, `web::Json<T>`) parse into types and reject malformed input; this is validation of **shape**, not of range, length or business rules (C03).
- `sqlx::query!` / `query_as!` macros and `.bind()` are parameterized; diesel's DSL is parameterized; SeaORM's query builder is parameterized (C04).
- `askama`, `tera` (autoescape for `.html`/`.htm`/`.xml` templates), `maud`, `minijinja` (autoescape by template extension) HTML-escape variables (C05).
- Integer overflow wraps in release builds (panics only in debug); this is a logic bug source, not memory unsafety.
- Frameworks add no security headers, no CORS, no CSRF, no rate limiting, no auth by default. Everything is opt-in.
- Body limits: axum `Bytes`/`Json` extractors limit bodies to 2 MB by default (`DefaultBodyLimit`); actix `web::Json` 2 MB (`JsonConfig`), `web::Payload`/`Bytes` 256 kB, form 16 kB (`PayloadConfig`, `FormConfig`); rocket `limits.json`/`form` default 1 MiB / 32 KiB, `data-form` 2 MiB; warp has none unless `warp::body::content_length_limit(n)`.

## Extractors, validation, mass assignment (C03, C02)
- `#[serde(deny_unknown_fields)]` on request structs makes unknown keys an error; absent it, extra fields are ignored (usually fine) but a DTO that is also the DB model lets clients set `role`, `is_admin`, `tenant_id`, `id`. Use separate input structs, `#[serde(skip_deserializing)]` on sensitive fields, and map explicitly (C02).
- `validator` crate: `#[derive(Validate)]` does nothing until `.validate()` is called (axum: use `ValidatedJson` wrappers; actix: `actix-web-validator`, `web::Json<T>` + `.validate()`). Report DTOs with `#[validate(...)]` attributes that no handler ever validates.
- `serde_json::Value` / `HashMap<String, Value>` bodies passed to a DB filter or merged into a record: NoSQL-style and mass-assignment risk.
- `#[serde(untagged)]` / `#[serde(flatten)]` enums with `typetag` or `serde_json::from_str::<Box<dyn Trait>>` for polymorphism: `typetag` is closed to registered types; fine. `bincode`/`rmp`/`postcard` on untrusted data are memory-safe but check length prefixes for allocation DoS (C29). `serde_yaml` is safe (no code exec), `pickle`-style code execution does not exist; `ron`/`bincode` with `Vec::with_capacity(untrusted)` can abort on OOM.

## Authentication and ordering (C01, C02, C11, C21)
- **axum**: layers wrap only what exists at the time: `Router::new().route("/a", ..).layer(auth)` protects `/a`; routes added **after** `.layer()` on the same router are not covered, use `.route_layer(auth)` (applies only to matched routes, avoids 401 on 404s) and `Router::merge` / `nest` deliberately. Layer order: the last `.layer()` added is the outermost. `ServiceBuilder::new().layer(a).layer(b)` runs `a` first.
- **actix**: `.wrap()` order is reverse of registration (last wrap runs first); `web::scope("/api").wrap(auth)` covers the scope only. A route registered on `App` outside the scope is public. Guards (`guard::Header`) are routing predicates, not security.
- **rocket**: request guards (`struct AdminUser; impl FromRequest for AdminUser`) must appear as a handler parameter; a guard that returns `Outcome::Forward` falls through to the next matching route (possibly an unauthenticated one with the same path and a lower rank), which is the classic Rocket auth bypass. Fairings run for every request but cannot reject (they can only set things); do not use them for authentication.
- **warp**: filters compose with `.and()`; `warp::any().and(auth()).and(path!(...))` vs forgetting to `.and(auth())` on one branch; `.or()` chains: a public filter ordered first with a permissive path can shadow a protected one. `recover()` rejection handlers decide whether failures leak details (C14).
- Auth via extractor is the dominant idiom: handlers taking `AuthUser`/`Claims` are protected, handlers without it are not. The inventory flags routes whose handler signature lacks an auth extractor; verify against middleware before reporting. Authenticated is not authorized: check that `Path<Uuid>` ids are joined with the user/tenant in the query (C11, C30).
- JWT: `jsonwebtoken::decode` with `Validation::default()` uses HS256 only and validates `exp`; `Validation::new(Algorithm::RS256)` with a key from config is fine. Findings: `validation.insecure_disable_signature_validation()`, `validate_exp = false`, `validate_aud = false` on multi-service tokens, accepting `Validation::new(header.alg)` taken from the token header (alg confusion), hard-coded secret in source (C12), `jsonwebtoken::dangerous_insecure_decode`. Password hashing: `argon2`, `bcrypt`, `scrypt` crates; `sha2::Sha256::digest(password)` is C26. Compare secrets with `subtle::ConstantTimeEq`, not `==` (C26).

## tower-http, middleware, limits (C07, C15, C29, C10)
```rust
use tower_http::{cors::CorsLayer, limit::RequestBodyLimitLayer, timeout::TimeoutLayer,
                 set_header::SetResponseHeaderLayer, trace::TraceLayer, catch_panic::CatchPanicLayer};
let cors = CorsLayer::new()
    .allow_origin(["https://app.example.com".parse::<HeaderValue>()?])   // not Any with credentials
    .allow_methods([Method::GET, Method::POST]).allow_credentials(true);
let app = Router::new().route(..)
    .layer(RequestBodyLimitLayer::new(1 << 20))                 // limits streaming bodies; axum DefaultBodyLimit only guards extractors
    .layer(TimeoutLayer::new(Duration::from_secs(15)))          // 408 on slow handlers/Slowloris-style bodies
    .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
    .layer(CatchPanicLayer::new())
    .layer(TraceLayer::new_for_http()).layer(cors);
```
- CORS findings: `CorsLayer::permissive()` / `very_permissive()` (reflects origin and allows credentials) in production, `allow_origin(Any)` + `allow_credentials(true)` (tower-http panics for the literal pair, but `AllowOrigin::predicate(|_, _| true)` or `mirror_request()` does not), actix-cors `Cors::permissive()` / `allow_any_origin()` + `supports_credentials()`, rocket_cors `AllowedOrigins::all()`. A suffix `ends_with("example.com")` predicate matches `evilexample.com`.
- Rate limiting: `tower_governor`, `actix-governor`, `tower::limit::RateLimitLayer` (global, not per-client). Absent on login/reset/OTP endpoints is C10. Trusting `X-Forwarded-For` in the key extractor without a trusted proxy is spoofable.
- Server timeouts: axum on hyper has no header-read timeout by default for HTTP/1 in older versions (set `hyper_util` `http1().header_read_timeout`); actix: `HttpServer::client_request_timeout`, `client_disconnect_timeout`, `keep_alive`, `max_connections`, `backlog`. Rocket: `shutdown`, `limits`. Reverse proxy timeouts may cover this (note, not finding) (C29).
- CSRF: cookie sessions need `axum_csrf`, `actix-csrf`, or an Origin/`Sec-Fetch-Site` check (C06). Sessions: `tower-sessions`, `actix-session` (cookie store signed/encrypted with a `Key`; `Key::generate()` at startup invalidates sessions on restart, `Key::from(&[0u8; 64])` is a hardcoded key), cookie flags `Secure`, `HttpOnly`, `SameSite` (C09, C21).

## Panics and blocking as DoS (C29)
- `unwrap()`, `expect()`, `[i]` indexing, slicing `&s[a..b]` on user strings (panics on non-char-boundary), `u32 - u32` underflow in debug, `.parse::<T>().unwrap()`, `HashMap[...]` lookups, `Duration::from_secs_f64(user)`, `String::from_utf8(..).unwrap()` on request data. In tokio a panic kills the task (the connection), actix recovers per worker, axum's hyper per-connection; one request cannot take the whole server down unless `panic = "abort"` is set in `Cargo.toml` or the panic poisons a `std::sync::Mutex` (then every later `lock().unwrap()` panics: report as DoS).
- Blocking inside async handlers (`std::fs::read`, `std::thread::sleep`, heavy CPU, `reqwest::blocking`, `diesel` sync calls) starves the tokio runtime; use `spawn_blocking`, `tokio::fs`, `web::block`.
- Unbounded: `mpsc::unbounded_channel`, `Vec::with_capacity(user_len)`, `read_to_end` on bodies without limits, `tokio::spawn` per request without a semaphore, `Json<Vec<T>>` with no length cap, recursion over user-controlled nested JSON (serde_json has a recursion limit of 128; `serde_json::Value` is safe, hand-written recursive parsers are not).
- Regex crate is linear-time (no ReDoS) but huge compiled patterns from user input can be large: `RegexBuilder::size_limit`. `fancy-regex` can backtrack (C29).

## Paths, processes, SSRF (C25, C24, C23, C13)
- `Path::new(base).join(user)`: an absolute `user` (`/etc/passwd`, `C:\x`) **replaces** the base; `..` is not resolved. Fix: reject absolute paths and `Component::ParentDir`, then `canonicalize()` both and check `starts_with(base_canon)` (canonicalize fails on nonexistent files; for new files canonicalize the parent). Use the `path-clean` crate only for lexical cleaning, not containment. `cap-std` / `std::fs` + `openat`-style (`cap_std::fs::Dir`) gives sandboxed access. `actix_files::Files` / `tower_http::services::ServeDir` / `NamedFile::open(user_path)` (actix `NamedFile::open` with user input is traversal; `ServeDir` rejects `..` but follows symlinks), rocket `PathBuf` guard (rejects `..` and dotfiles by default; `FileServer` hides dotfiles unless `Options::DotFiles`).
- Uploads: `multer`/`axum::extract::Multipart`/`actix-multipart` field `file_name()` is client-controlled: generate names, cap sizes while streaming, sniff magic bytes (`infer` crate) (C13). Archive extraction with `zip`/`tar` `unpack` on untrusted archives: `tar::Archive::unpack` checks paths since 0.4.x, `zip::ZipArchive::extract` uses `enclosed_name`, but manual `entry.name()` joins are zip slip.
- `std::process::Command::new("sh").arg("-c").arg(user)` is command injection; `Command::new(bin).arg(user)` avoids the shell but allows argument injection (`--`, leading `-`). On Windows, `Command` arg quoting for `.bat`/`.cmd` is unsafe (CVE-2024-24576 BatBadBut, fixed in Rust 1.77.2): avoid passing untrusted data to batch files (C24).
- `reqwest::get(user_url)` without allowlisting host/IP, redirects (`redirect::Policy::limited(10)` default follows to internal hosts), no `.timeout()` (C23, C29). Resolve and check IPs after DNS to defeat rebinding.

## Crypto and TLS (C26, C08)
- `rand::thread_rng()` is a CSPRNG in rand 0.8/0.9 (ChaCha-based, reseeded) and acceptable for tokens, but `rand::rngs::SmallRng`, `StdRng::seed_from_u64(time)`, `fastrand`, `oorandom` and `rand::random` seeded deterministically are not; prefer `OsRng` / `getrandom` for keys, session ids, reset tokens (C26). `Uuid::new_v4()` is random (fine for ids), `Uuid::new_v1/v7` are not secrets.
- TLS verification off: reqwest `danger_accept_invalid_certs(true)`, `danger_accept_invalid_hostnames(true)`, native-tls `danger_accept_invalid_certs`, rustls `dangerous().with_custom_certificate_verifier(...)` returning Ok, `tokio-tungstenite` with a no-verify connector. Report unless gated by `#[cfg(test)]`/debug builds only. Server side: prefer `rustls` with `axum-server` / `actix-web` `rustls` feature; plain HTTP behind a TLS-terminating proxy is fine (C08).
- Crypto crates: RustCrypto (`aes-gcm`, `chacha20poly1305`), `ring`, `orion`. Findings: static or reused nonce with `aes-gcm`/ChaCha (`Nonce::from_slice(&[0u8; 12])`), `Aes128Ecb`, `md5`/`sha1` for passwords or signatures, `hmac` verify via `==` instead of `verify_slice`, home-grown token formats.

## Unsafe, FFI, fuzzing (C36)
Grep `unsafe`, `extern "C"`, `#[no_mangle]`, `transmute`, `from_raw_parts`, `get_unchecked`, `MaybeUninit`, `static mut`, `slice::from_raw_parts_mut`, `Box::from_raw`, `libc::`, `*const`/`*mut`. Check each `unsafe` for a documented invariant, input-controlled lengths, `Send`/`Sync` manual impls (`unsafe impl Send`), and C library bindings that parse untrusted data (image, font, compression, XML). `#![forbid(unsafe_code)]` in the crate root is a strong positive signal. Tooling: `cargo geiger` (unsafe counts, including dependencies), `cargo miri test` (UB in tests), `cargo-fuzz` / `cargo fuzz run` with libFuzzer for parsers, `cargo clippy -- -W clippy::undocumented_unsafe_blocks`. Controls, tooling and evidence rules: [platform.md](../controls/platform.md) (C36).

## Dependencies and supply chain (C17, C33)
- `cargo audit` (RustSec advisories, `Cargo.lock` required: libraries often do not commit it, applications must), `cargo deny check advisories licenses bans sources` with a `deny.toml`, `cargo vet` / `cargo crev` for trust, `cargo outdated`, `cargo tree -d` for duplicates. Yanked crates and unmaintained advisories (`RUSTSEC-*` informational) are lower severity.
- Findings: `[patch.crates-io]` / `git = "..."` dependencies without `rev` (floating branch), `path` deps to outside the repo, build scripts (`build.rs`) and proc-macros from small or new crates (they run at compile time), typosquats (`rustdecimal` style), `registry` overrides in `.cargo/config.toml`, `CARGO_REGISTRIES_*_TOKEN` committed (C12), `cargo install` of unpinned tools in CI (C20), release profile with `overflow-checks = false` on arithmetic-critical code, `panic = "abort"` plus `catch_unwind` assumptions.

## Config files that matter
`Cargo.toml` (features such as `tls`, `openssl-vendored`, debug features enabled by default), `Cargo.lock`, `deny.toml`, `.cargo/config.toml`, `rust-toolchain.toml` (an old pinned toolchain misses std fixes, C17), `Rocket.toml` (`secret_key` hard-coded or committed when the `secrets` feature is on; `address = "0.0.0.0"`, `[debug]` profile values in prod, `tls` section), `config/*.toml`, `.env` loaded by `dotenvy` and committed (C12), `Dockerfile` (multi-stage, non-root, `FROM scratch`/distroless, `cargo build --release --locked`).

## Common false positives
- `unwrap()`/`expect()` on constants, `Regex::new("literal")`, `OnceLock` init at startup, or after an explicit check: only report panics reachable from request data.
- `unsafe` in well-known crates' internals (tokio, hyper); report only the project's own `unsafe` and dependencies flagged by advisories.
- `format!` building SQL from constants or from allowlisted column enums (`sqlx::QueryBuilder::push_bind` is parameterized; `push` is not).
- `CorsLayer::permissive()` behind `cfg!(debug_assertions)` or a dev-only feature; confirm the release profile.
- `rand::thread_rng()` for tokens (it is cryptographically secure in modern rand); report weaker generators and seeded RNGs.
- `danger_accept_invalid_certs` in tests or example binaries.
- Missing CSRF on token-authenticated JSON APIs; missing auth on health/metrics endpoints bound to a private interface (still check the bind address).
- `Path::join` with a server-generated segment (UUID, validated enum) rather than user input.
