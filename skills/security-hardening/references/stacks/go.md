# Go: net/http, chi, gin, echo, fiber, gorilla

## Built-in defaults
| Concern | net/http | chi | gin | echo | fiber |
|---|---|---|---|---|---|
| Security headers | none | none (`middleware` has none) | none | none (`middleware.Secure()` opt-in) | none (`helmet` middleware opt-in) |
| CORS | none | `go-chi/cors` opt-in | `gin-contrib/cors` opt-in | `middleware.CORS()` opt-in (default allows `*`) | `cors` middleware opt-in (default `*`) |
| CSRF | none | none | none | `middleware.CSRF()` opt-in | `csrf` middleware opt-in |
| Body limit | none | none | none (multipart memory 32 MB) | `BodyLimit` opt-in | 4 MB default |
| Server timeouts | **none** on `http.ListenAndServe` | same | same (`router.Run`) | same | fasthttp defaults, no read timeout |
| Validation | none | none | `binding:"required"` tags only if you call `ShouldBind*` | `Validate` must be registered | none |
| Panic recovery | per-conn goroutine recovers, logs stack | `middleware.Recoverer` opt-in | `gin.Default()` has Recovery, `gin.New()` does not | `middleware.Recover()` opt-in | `recover` opt-in |

Safe out of the box (do not report): `html/template` contextual auto-escaping (C05), `database/sql` placeholders (C04), Go memory safety (C36 unless `unsafe`/cgo), `http.ServeFile` rejects `..` in the request path, `net/http` rejects malformed headers and request smuggling variants in modern versions, `crypto/tls` defaults are sane (TLS 1.2 minimum for clients since Go 1.18 and for servers since Go 1.22; older toolchains accept TLS 1.0 on servers unless `MinVersion` is set).

Everything else is opt-in, so missing controls are common and real. Check **registration order**: chi, gin and echo apply `Use` middleware only to routes registered after it, and `Group`-scoped `Use` only to that group.

## Typical sinks (grep these, with control)
- `fmt.Sprintf("SELECT ... %s", x)`, `"... " + x` passed to `db.Query/Exec/QueryRow`, `sqlx.Select`, GORM `db.Raw(`, `.Where("name = '" + x + "'")`, `.Order(userInput)`, `.Exec(` with concatenation (C04). Safe: `db.Where("name = ?", x)`, `db.Where(&User{Name: x})`, `sqlx.NamedExec`. Identifiers (table, column, ORDER BY) cannot be placeholders: require an allowlist.
- `text/template` rendering HTML, `template.HTML(x)`, `template.JS`, `template.URL`, `template.HTMLAttr` casts on user data, `w.Write([]byte(...))` / `fmt.Fprintf(w, "<...%s", x)` with `Content-Type: text/html`, gin `c.Data`/`c.HTML` with `template.HTML` (C05).
- `exec.Command("sh", "-c", x)`, `exec.Command("bash", "-c", ...)`, `exec.CommandContext` with request data in argv. `exec.Command(name, args...)` without a shell is safe from metacharacters but still allows argument injection (`-o`, `--upload-pack`); pass `--` before user values (C24).
- `os.Open(filepath.Join(base, userPath))`, `http.ServeFile(w, r, userPath)`, `http.Dir(".")` file server over the working dir, `archive/zip` entry names joined to a dir (zip slip), `os.WriteFile` with `header.Filename` (C25, C13).
- `http.Get(userURL)`, `http.Client{}` with no `Timeout`, `http.DefaultClient`, redirects followed to internal hosts (C23, C29).
- `math/rand` for tokens/IDs/passwords (`rand.Intn`, `rand.Seed(time.Now()...)`), `crypto/md5`, `crypto/sha1`, `crypto/des`, `crypto/rc4`, ECB via `cipher.Block.Encrypt` loops, `==` / `bytes.Equal` on MACs or tokens (use `subtle.ConstantTimeCompare` / `hmac.Equal`) (C26).
- `tls.Config{InsecureSkipVerify: true}`, `MinVersion` below `tls.VersionTLS12`, `http.ListenAndServe` serving credentials without TLS or a TLS-terminating proxy (C08).
- `jwt.Parse` / `jwt.ParseWithClaims` whose keyfunc does not check `token.Method` (alg confusion), `jwt.ParseUnverified` used for auth, `jwt.WithoutClaimsValidation()` (C01).
- `unsafe.Pointer`, `reflect.SliceHeader`, `//go:linkname`, `import "C"` with unchecked buffer sizes (C36).
- `json.NewDecoder(r.Body).Decode(&v)` with no `MaxBytesReader`, `io.ReadAll(r.Body)`, `ParseMultipartForm(1<<40)` (C29).
- `log.Printf("%v", r)` / logging `Authorization`, `Cookie`, bodies; user input in log lines without sanitising newlines (C16).
- `w.Write(err.Error())`, `http.Error(w, err.Error(), 500)` leaking DB/driver errors (C14).

## Middleware ordering and authorization
Typical safe stack, outermost first: panic recovery, request ID, access log, security headers, CORS, body limit/timeout, rate limit, authentication, authorization, handler. Rate limit before auth so credential stuffing is counted (C10).

Report as C02 when a route group registers its `Use(auth)` after the handlers, when auth is applied to `/api` but admin routes were mounted on the parent router, or when `Group` is created from the root (`r.Group` in gin keeps parent middleware, but a fresh `gin.New()` engine or `http.NewServeMux()` sub-mux does not). Mux-wrapping patterns (`mux.Handle("/admin/", adminOnly(h))`) are per-route: check every route, not the first. Go 1.22 patterns: `"GET /x"` also matches HEAD, and `"/x/"` matches the whole subtree; an auth wrapper on `/x` does not cover `/x/y`.

Authentication is not authorization: after the auth middleware, handlers must still scope queries by the authenticated user/tenant (`WHERE id = ? AND owner_id = ?`) (C11, C30). `r.PathValue("id")` / `c.Param("id")` passed straight to a query is the standard IDOR sink.

## CSRF, CORS, cookies
- Cookie-session apps need CSRF protection: `gorilla/csrf` (`csrf.Protect(key, csrf.Secure(true))` and `csrf.TrustedOrigins`), `justinas/nosurf`, echo `middleware.CSRF`, fiber `csrf`. gorilla/csrf's `Secure` defaults to true; setting `csrf.Secure(false)` in production is a finding. Bearer-token APIs are not CSRF-prone (C06). Go 1.25 has `http.CrossOriginProtection` (Fetch-Metadata/Origin check), a valid alternative.
- CORS: `AllowedOrigins: []string{"*"}` with `AllowCredentials: true`, or an `AllowOriginFunc` that returns true / reflects the Origin / uses `strings.HasSuffix(origin, "example.com")` (matches `evilexample.com`) (C07). Browsers refuse `*` with credentials, but reflection does not.
- Cookies: `http.Cookie{}` defaults are `Secure=false`, `HttpOnly=false`, `SameSite` unset. Every cookie constructed by hand needs all three (C09, C21). `gorilla/sessions` `Options` default to neither Secure nor HttpOnly in older versions; `CookieStore` is signed (and encrypted only with a second key), so do not store secrets in it without an encryption key.

## http.Server hardening (C29)
`http.ListenAndServe(addr, h)` and `router.Run()` create a server with **no timeouts**: Slowloris and idle-connection exhaustion. Fix:
```go
srv := &http.Server{
    Addr:              ":8080",
    Handler:           h,
    ReadHeaderTimeout: 5 * time.Second,   // the Slowloris guard; ReadTimeout also bounds the body
    ReadTimeout:       15 * time.Second,
    WriteTimeout:      30 * time.Second,  // not for streaming/SSE handlers: use http.NewResponseController
    IdleTimeout:       60 * time.Second,
    MaxHeaderBytes:    1 << 16,
}
go srv.ListenAndServe()
// graceful shutdown on SIGTERM
ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
defer stop(); <-ctx.Done()
shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second); defer cancel()
srv.Shutdown(shutdownCtx)
```
Body size: `r.Body = http.MaxBytesReader(w, r.Body, 1<<20)` before decoding (gin: `c.Request.Body = http.MaxBytesReader(...)`; echo `middleware.BodyLimit("1M")`; fiber `BodyLimit`). `ParseMultipartForm(maxMemory)` only caps memory, not total size: wrap the body too.

Also check: outbound `http.Client{Timeout: ...}` and `context.WithTimeout` on DB/RPC calls (a handler with no deadline lives as long as a slow dependency); unbounded `go func()` per request; goroutines blocked on unbuffered channels or missing `ctx.Done()` select (leak, C29); `time.After` in loops; `for { select { default: } }` busy loops; unbounded `sync.Map`/slice caches keyed by user input; regex on user input is linear in RE2 (safe from ReDoS, do not report).

## Files and paths (C25, C13)
`filepath.Join(base, userInput)` does not stop `../`; `filepath.Clean("/" + userInput)` before joining does, because it resolves against a virtual root. Better: `filepath.Rel` containment check after `filepath.Abs`, plus `EvalSymlinks` if symlinks can exist, or Go 1.24 `os.OpenRoot(base)` / `root.Open(name)`, which confines access and rejects escapes including symlinks.
```go
root, err := os.OpenRoot(uploadDir); if err != nil { return err }
defer root.Close()
f, err := root.Open(name)   // ".." or an escaping symlink returns an error
```
Uploads: ignore `header.Filename` for the stored name (generate a UUID), `http.DetectContentType` on the first 512 bytes for type, cap size with `MaxBytesReader`, store outside the web root. `http.FileServer(http.Dir("."))` or serving a dir that contains `.env`/`.git` is C12/C25.

## Authentication and crypto
```go
tok, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {
    if t.Method.Alg() != jwt.SigningMethodHS256.Alg() { return nil, fmt.Errorf("unexpected alg %q", t.Header["alg"]) }
    return secret, nil
}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired(), jwt.WithIssuer(iss), jwt.WithAudience(aud))
```
golang-jwt v4+/v5 verify the signature, but without `WithValidMethods` or a keyfunc `Method` check an RSA public key used as an HMAC secret is accepted (alg confusion). `jwt.ParseUnverified` is for debugging only. Passwords: `golang.org/x/crypto/bcrypt` (cost 12+), `argon2.IDKey`, or `scrypt`; `sha256.Sum256(password)` is C26. Random: `crypto/rand` (`rand.Read`, `rand.Text` in Go 1.24); `math/rand` is predictable (math/rand/v2 is still not for secrets). Compare secrets with `subtle.ConstantTimeCompare`.

## gRPC (C27)
Auth and validation belong in interceptors: `grpc.ChainUnaryInterceptor(recovery, auth, validate)` and the stream equivalent. Findings: only unary interceptors registered (streaming RPCs bypass auth), `grpc.WithInsecure()` / `insecure.NewCredentials()` in production code, `reflection.Register(s)` on a public server, no `grpc.MaxRecvMsgSize` (default 4 MB is fine, `math.MaxInt32` is not), no `keepalive.ServerParameters` / `MaxConnectionAge`, auth interceptor that skips methods by `strings.HasPrefix(info.FullMethod, ...)` too broadly.

## Dependencies and tooling (C17, C33)
Run `govulncheck ./...` (reachability-aware, preferred over matching versions), `go list -m -u all`, check `go.mod` for `replace` directives pointing at forks or local paths, `go mod verify`, `GOFLAGS=-mod=mod` in CI (drifting deps), `GONOSUMDB`/`GONOSUMCHECK`/`GOINSECURE`/`GOFLAGS=-insecure` (C33). Vendor dirs are not scanned by lock-file tools. Also `staticcheck`, `gosec ./...` (signals only; `G104` unchecked errors and `G404` math/rand are noisy), `go vet`, and `go test -race`. Race conditions on shared maps/counters/balances are C22 (check-then-act without a transaction or `SELECT ... FOR UPDATE`).

## Common false positives
- `exec.Command` with a constant binary and constant args, or user data only in a position after `--`.
- `math/rand` for jitter, retry backoff, shuffling non-secret data, test fixtures.
- `InsecureSkipVerify: true` in `_test.go` or behind a documented local-dev flag that cannot be enabled in a release build; still report it if the flag is an env var in production code.
- `sha1`/`md5` for ETags, cache keys, git-style content addressing, or non-security checksums (C26 only if used for auth, signatures or passwords).
- `unsafe` for zero-copy string/byte conversion (`unsafe.String`, `unsafe.Slice`) on data that is not mutated afterwards.
- `template.HTML` on constants or on output of a sanitiser such as `bluemonday`.
- `fmt.Sprintf` building SQL from constants or from allowlisted identifiers.
- Missing `ReadTimeout` when a fronting proxy enforces timeouts and the Go server is not exposed (note in report, lower severity).
- Missing CSRF on JSON APIs authenticated only by an `Authorization` header.

## Config files that matter
`main.go` / `cmd/*/main.go` (server construction, middleware order), `go.mod`, `Dockerfile` (`FROM scratch`/distroless/non-root user, `CGO_ENABLED=0`, `-trimpath`, no secrets in `ARG`), `.env` loading via `godotenv` committed to git (C12), `config.yaml` with default DB passwords (C18), `Makefile`/CI running `govulncheck` (C20).
