# .NET: ASP.NET Core (MVC, Razor Pages, Minimal APIs, Blazor, SignalR)

## Built-in defaults
Safe out of the box (do not report unless disabled or bypassed):
- Razor (`@Model.X`, tag helpers) HTML-encodes output (C05). Blazor encodes too.
- EF Core LINQ queries and `FromSqlInterpolated` / `ExecuteSqlInterpolated` are parameterized (C04). Dapper with anonymous-object parameters is parameterized.
- MVC `[ApiController]` returns automatic 400 on invalid `ModelState`; `[ValidateAntiForgeryToken]`-style validation is automatic for Razor Pages (`AutoValidateAntiforgeryToken` filter) but **not** for MVC controllers or APIs unless added (C06).
- Cookie authentication cookies are `HttpOnly`; Identity password hashing is PBKDF2 (HMAC-SHA512 in v3 format, 100k+ iterations in recent versions). Data Protection encrypts cookies/antiforgery tokens with AES-256-CBC + HMAC.
- Kestrel limits: request body 30 MB (`MaxRequestBodySize`), header size limits, request header timeout 30 s, keep-alive timeout 130 s. Multipart per-field limits apply (128 MB body limit for forms).
- No default CORS, no default security headers, no default rate limiting, no default HSTS (HSTS middleware ignores localhost and is only emitted over HTTPS).
- `DeveloperExceptionPage` is enabled automatically only when `ASPNETCORE_ENVIRONMENT=Development` in the default host builder.

## Authentication and authorization (C01, C02, C11)
```csharp
builder.Services.AddAuthorization(o =>
    o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());   // deny by default
app.UseAuthentication();   // before UseAuthorization
app.UseAuthorization();    // after UseRouting (implicit in minimal hosting), before endpoints
```
- No `FallbackPolicy` means any controller/endpoint without `[Authorize]` is anonymous. `[AllowAnonymous]` overrides class-level `[Authorize]` and the fallback; list every use.
- Controllers: `[Authorize]` on a base class is inherited, on an action it only protects that action. `[Authorize(Roles = "Admin")]` roles are case-insensitive strings that must match claims exactly; `Policy = "X"` that does not exist at startup throws only on first use.
- Minimal APIs: `app.MapGet("/x", h)` is public unless `.RequireAuthorization()` is chained, set on the `MapGroup`, or a fallback policy exists. Endpoint filters do not replace auth.
- Middleware ordering bugs: `UseAuthorization` before `UseAuthentication`, or `UseCors`/`UseRouting` ordering wrong, makes `[Authorize]` evaluate against an anonymous user (usually fail-closed) or skip CORS headers. Custom middleware that checks `Request.Path.StartsWithSegments("/admin")` is bypassable by case/encoding/`//` differences: prefer endpoint metadata.
- Resource-based checks: `IAuthorizationService.AuthorizeAsync(User, resource, policy)` for ownership; `[Authorize]` alone is authentication plus role, not ownership (C11). `db.Orders.Find(id)` / `FirstOrDefault(o => o.Id == id)` without `&& o.UserId == userId` is IDOR. Look for a global query filter (`modelBuilder.Entity<T>().HasQueryFilter(...)`) before reporting; `IgnoreQueryFilters()` removes it (C30).
- JWT bearer: `ValidateIssuer/ValidateAudience/ValidateLifetime/ValidateIssuerSigningKey` all true, `RequireSignedTokens` true, `ClockSkew` modest, `ValidAlgorithms` set, `RequireHttpsMetadata = true`. `TokenValidationParameters { ValidateIssuerSigningKey = false }`, `SignatureValidator = (t, p) => new JwtSecurityToken(t)`, `ValidateLifetime = false`, `new JwtSecurityTokenHandler().ReadJwtToken(token)` used for auth are findings (C01).
- Identity options: `Lockout.MaxFailedAccessAttempts` / `DefaultLockoutTimeSpan` and `lockoutOnFailure: true` in `PasswordSignInAsync` (defaults: lockout on for new users, 5 attempts, 5 minutes, but `lockoutOnFailure` defaults to false in the `SignInManager` call), `Password.RequiredLength` >= 8-12, `RequireConfirmedEmail`, `SignIn.RequireConfirmedAccount`, `User.RequireUniqueEmail`. Weakened options (`RequiredLength = 1`, `Lockout.AllowedForNewUsers = false`) are C01/C10.
- Cookie options: `Cookie.HttpOnly = true`, `SecurePolicy = CookieSecurePolicy.Always`, `SameSite = Lax|Strict`, `ExpireTimeSpan`, `SlidingExpiration`, `LoginPath`. `SameSite = None` needs `Secure` and a reason (C09, C21). `CookieSecurePolicy.None`/`SameAsRequest` behind a TLS-terminating proxy without `UseForwardedHeaders` sends non-Secure cookies.

## CSRF (C06)
- Cookie-authenticated MVC/API: add `services.AddControllersWithViews(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()))`; Razor Pages already do. JS clients send the token in the `RequestVerificationToken` header (set via `AddAntiforgery(o => o.HeaderName = "X-CSRF-TOKEN")`).
- Minimal APIs (.NET 8+): `app.UseAntiforgery()` is required for form binding endpoints; JSON endpoints authenticated by cookies still need explicit antiforgery or an Origin check. `[IgnoreAntiforgeryToken]` / `.DisableAntiforgery()` on a cookie-auth state-changing endpoint is a finding.
- Bearer-token-only APIs are not CSRF-prone.

## Injection and output (C04, C05, C24)
- SQL: `FromSqlRaw($"... {x}")` / `FromSqlRaw("..." + x)` / `ExecuteSqlRaw($"...")` / `Database.ExecuteSqlCommand` with interpolation are injection. `FromSqlInterpolated($"... {x}")` and `FromSql($"...")` (EF Core 7+) are safe, but `FromSqlRaw(string.Format(...))`, and an interpolated string first stored in a `string` variable then passed to `FromSqlRaw`, are not. `SqlCommand.CommandText = "..." + x`, `new SqlCommand($"...")`, Dapper `Query($"...")`, `.OrderBy(userString)` via `System.Linq.Dynamic.Core` (dynamic LINQ is code-injection-adjacent; allowlist columns).
- XSS: `@Html.Raw(x)`, `new HtmlString(x)`, `Content(html, "text/html")`, `MarkupString` in Blazor, `@((MarkupString)x)`, `HtmlHelper.Raw`, `<script>var x = '@Model.X'</script>` (HTML encoding is not JS encoding; use `@Json.Serialize`/`JsonSerializer`), `Response.WriteAsync(userHtml)`, tag helpers `asp-` vs raw `href="@Model.Url"` (javascript: URLs, C05/C31).
- Deserialization: `BinaryFormatter` (removed from .NET 9 runtime; any use is a finding), `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`, `JavaScriptSerializer` with `SimpleTypeResolver`, Newtonsoft `TypeNameHandling` other than `None` (`Auto`, `All`, `Objects`, `Arrays`) on untrusted JSON (also `$type` in `JsonConvert.DeserializeObject` with `SerializationBinder` missing), `DataContractSerializer` with `knownTypes` from input, `XmlSerializer` with `Type.GetType(userString)`, `Activator.CreateInstance(Type.GetType(x))`. System.Text.Json is safe by default; polymorphism needs explicit `[JsonDerivedType]`.
- XXE: `XmlDocument` before .NET 4.5.2 and `XmlTextReader` with `DtdProcessing.Parse` or `XmlResolver` set; modern defaults (`XmlReader.Create` with `DtdProcessing.Prohibit`) are safe. Set `XmlResolver = null` explicitly.
- Commands: `Process.Start(new ProcessStartInfo { FileName = "cmd.exe", Arguments = "/c " + x, UseShellExecute = ... })`. `ArgumentList` avoids quoting bugs; never pass user input as the executable (C24). Roslyn `CSharpScript.EvaluateAsync(userCode)` and `CodeDomProvider.CompileAssemblyFromSource` are code execution.
- Regex: `new Regex(userPattern)` or catastrophic patterns without `matchTimeout` (backtracking engine, ReDoS, C29). Prefer `RegexOptions.NonBacktracking` (.NET 7+) or a timeout.

## Mass assignment and validation (C02, C03)
- Binding to EF entities (`[FromBody] User user` then `db.Update(user)` / `db.Add(user)`) lets clients set `IsAdmin`, `Role`, `TenantId`, `Id`. Use input DTOs/records, `[Bind("Name,Email")]` on MVC actions (Razor Pages: `[BindProperty]` on a view-model, not the entity), `[JsonIgnore]` / `[BindNever]` on sensitive properties. `TryUpdateModelAsync` with an include list is safe.
- `[BindProperty(SupportsGet = true)]` binds query strings to state-changing pages. `[ApiController]` model validation does not run for `Minimal APIs` before .NET 10: validate with FluentValidation / `MiniValidation` / DataAnnotations manually. Check `[Required]`, `[StringLength]`, `[Range]`, `[RegularExpression]` on DTOs.
- Open redirects: `Redirect(returnUrl)` without `Url.IsLocalUrl(returnUrl)` / `LocalRedirect` (C03).

## Files and paths (C25, C13)
- `Path.Combine(baseDir, userInput)`: if `userInput` is rooted (`/etc/passwd`, `C:\x`), the result **replaces** the base; `..` is not collapsed. Always `Path.GetFullPath(Path.Combine(...))` and verify `StartsWith(baseFull + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)` (OrdinalIgnoreCase on Windows). `Path.GetFileName(userName)` strips directories and is a good minimal step for names but still allow only generated names.
- `IFormFile.FileName` is client-supplied: never use it for the stored path; `ContentType` is client-supplied: sniff magic bytes. Enforce `[RequestSizeLimit]`, `[RequestFormLimits(MultipartBodyLengthLimit=...)]`, or `Kestrel.Limits.MaxRequestBodySize`; stream large files instead of `IFormFile` buffering. Store outside `wwwroot`; `UseStaticFiles` with `ServeUnknownFileTypes = true` or `UseDirectoryBrowser` on a dir with uploads/secrets is a finding.
- `File(path, ...)` / `PhysicalFile(userPath, ...)` / `System.IO.File.ReadAllText(userPath)`; `ZipArchiveEntry.FullName` zip slip when extracting with `ExtractToFile` (`ZipFile.ExtractToDirectory` is safe in modern .NET).

## HTTPS, headers, CORS, errors (C08, C15, C07, C14)
```csharp
if (!app.Environment.IsDevelopment()) { app.UseExceptionHandler("/error"); app.UseHsts(); }
app.UseHttpsRedirection();       // behind a proxy: app.UseForwardedHeaders() FIRST, with KnownProxies/KnownNetworks set
app.UseStaticFiles();
app.UseRouting();
app.UseCors("Spa");              // between UseRouting and UseAuthentication/UseAuthorization
app.UseRateLimiter();
app.UseAuthentication(); app.UseAuthorization();
```
- `UseDeveloperExceptionPage()` unconditional, `ASPNETCORE_ENVIRONMENT=Development` in Dockerfile/compose/k8s for production, `app.UseExceptionHandler` missing (default error page may include stack traces) are C14.
- `ForwardedHeadersOptions { ForwardedHeaders = All }` with `KnownProxies.Clear()` / `KnownNetworks.Clear()` on an internet-exposed server lets clients spoof `X-Forwarded-For/Proto` (C10, C16, C08).
- CORS: `AllowAnyOrigin()` + `AllowCredentials()` throws at runtime, but `SetIsOriginAllowed(_ => true)` + `AllowCredentials()` reflects any origin (finding). `WithOrigins("https://*.example.com")` + `SetIsOriginAllowedToAllowWildcardSubdomains()` is fine only if you own all subdomains. A named policy defined but never applied (`UseCors` missing or `[EnableCors]` absent) means no CORS headers: not a vulnerability (C07).
- Security headers are absent by default: look for `NetEscapades.AspNetCore.SecurityHeaders`, `NWebsec`, or a custom middleware adding `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`; `server: Kestrel` header via `AddServerHeader = false`.

## Rate limiting and availability (C10, C29)
.NET 7+ `Microsoft.AspNetCore.RateLimiting`: `AddRateLimiter(o => o.AddFixedWindowLimiter("auth", ...))`, then `.RequireRateLimiting("auth")` / `[EnableRateLimiting("auth")]`; the limiter does nothing unless `UseRateLimiter()` runs. Partition by authenticated user or IP (with correct forwarded headers). Also set Kestrel `Limits` (`MaxConcurrentConnections`, `RequestHeadersTimeout`, `MinRequestBodyDataRate`), `HttpClient.Timeout`, `CancellationToken` plumbing, `[RequestTimeout]` (.NET 8), and avoid `.Result` / `.Wait()` on async calls (thread-pool starvation).

## Data Protection, secrets, crypto (C12, C26, C21)
- Data Protection keys default to the local profile directory (or in-memory in containers): after restart or on multiple instances all cookies/antiforgery tokens/reset tokens become invalid or fail. Persist with `PersistKeysToFileSystem` / `...ToAzureBlobStorage` / `...ToStackExchangeRedis` / `...ToDbContext`, `ProtectKeysWith...` (certificate, Key Vault), and a stable `SetApplicationName`. Keys stored unencrypted in a public repo/volume are a finding.
- Secrets: `appsettings.json` / `appsettings.Production.json` with connection strings, `Jwt:Key`, API keys committed (C12); use `dotnet user-secrets` (development only; stored outside the repo), environment variables, Azure Key Vault / AWS Secrets Manager. `appsettings.Development.json` with real secrets is still committed secrets. `launchSettings.json` env vars are dev only but are committed.
- Crypto: `new Random()` / `Random.Shared` for tokens (use `RandomNumberGenerator`), `MD5.Create()`, `SHA1.Create()`, `DES`, `TripleDES`, `RC2`, `Aes` with `CipherMode.ECB` or a static/zero IV, `Rfc2898DeriveBytes` with `new Rfc2898DeriveBytes(pw, salt, 1000)` (use >= 600,000 SHA-256 iterations or Argon2), `==` on MACs (use `CryptographicOperations.FixedTimeEquals`), `ServicePointManager.ServerCertificateValidationCallback = (...) => true` or `HttpClientHandler.DangerousAcceptAnyServerCertificateValidator` outside tests (C26, C08).

## SignalR, gRPC, APIs (C27)
- Hubs: `[Authorize]` on the hub class/methods and `MapHub<ChatHub>("/chat").RequireAuthorization()`; WebSocket auth via the `access_token` query string (`OnMessageReceived`) logs tokens in URLs; check `AllowedOrigins`/CORS for hubs, `Clients.All` broadcasts of per-user data, groups joined by client-supplied names without checking membership, `MaximumReceiveMessageSize` (default 32 KB, raising it is C29).
- gRPC: `AddGrpc(o => o.Interceptors.Add<AuthInterceptor>())`, `[Authorize]` on services, `MapGrpcReflectionService()` on public hosts, `MaxReceiveMessageSize = null`.
- Swagger/OpenAPI UI exposed in production (`app.UseSwagger()` without an environment check) is C14/C27; GraphQL (HotChocolate): `AddAuthorization`, query depth/complexity limits, introspection off in prod.
- Webhooks: signature verification with `CryptographicOperations.FixedTimeEquals` over the raw body.

## Dependencies and tooling (C17, C33)
`dotnet list package --vulnerable --include-transitive`, `dotnet list package --deprecated`, `dotnet list package --outdated`; NuGet audit (`<NuGetAudit>true`, `NuGetAuditMode=all` in .NET 8 SDK+); `Directory.Packages.props` central versions; `packages.lock.json` with `RestorePackagesWithLockFile` and `--locked-mode` in CI; `nuget.config` with `<packageSourceMapping>` (dependency confusion, C33), no `http://` sources, no embedded feed passwords; analyzers (`Microsoft.CodeAnalysis.NetAnalyzers`, `SecurityCodeScan.VS2019`) are signals only.

## Common false positives
- Missing `[Authorize]` when a global `FallbackPolicy` or a `MapGroup(...).RequireAuthorization()` covers it; or controllers filtered by a custom `IControllerModelConvention` adding `AuthorizeFilter`.
- `FromSqlRaw("SELECT ...")` with a constant string and `SqlParameter`s; `FromSqlRaw` with an interpolated string made only from constants/enum names.
- `Html.Raw` on content from a trusted sanitiser (`HtmlSanitizer`) or static resources; `MarkupString` from constants.
- `[ValidateAntiForgeryToken]` missing on Razor Pages (auto) or on token-authenticated API controllers.
- `AllowAnyOrigin()` without credentials on a public read-only API.
- `new Random()` for non-security data (sampling, jitter, seed data); `MD5`/`SHA1` for ETags and cache keys.
- `TypeNameHandling.None` (default), `UseDeveloperExceptionPage` inside an `IsDevelopment()` block.
- `appsettings.json` placeholders (`"ConnectionStrings": { "Default": "" }`) and `user-secrets` IDs (`UserSecretsId` in csproj is not a secret).
