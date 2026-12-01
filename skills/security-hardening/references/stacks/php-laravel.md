# PHP / Laravel

## Defaults that protect you (verify they are not disabled)
- CSRF: `VerifyCsrfToken` (`ValidateCsrfToken` in Laravel 11+) for the `web` group. Check `$except` / `validateCsrfTokens(except: [...])` for over-broad exclusions.
- Blade `{{ }}` escapes; Eloquent and the query builder bind values.
- Session cookie HttpOnly; `SameSite=lax` by default in `config/session.php`.
- Passwords: `Hash::make` (bcrypt by default, argon2 configurable).
- API routes: `throttle:api` in the default `api` group; Breeze/Fortify/Jetstream throttle login.
- Encrypted cookies (`EncryptCookies`).

## Production configuration
`.env`: `APP_ENV=production`, `APP_DEBUG=false` (Ignition/debug pages leak env and have had RCE history: CVE-2021-3129), `APP_KEY` set and secret, `SESSION_SECURE_COOKIE=true`, `SESSION_DOMAIN` not broader than needed, DB user not `root`, `DB_SSLMODE`/`MYSQL_ATTR_SSL_CA` for remote DBs. `.env` must never be in the web root's served files or committed. `config/cors.php`: `allowed_origins` not `['*']` with `supports_credentials => true`. Force HTTPS: `URL::forceScheme('https')` in production and `TrustProxies` configured.

## Sinks
- `{!! $x !!}` with user data (C05).
- `DB::raw`, `whereRaw`, `orderByRaw`, `selectRaw`, `havingRaw` with interpolated `$request` data; `DB::statement("... $x")` (C04).
- Mass assignment: `$guarded = []`, `Model::create($request->all())`, `$model->fill($request->all())`, `update($request->all())` (C02/C03). Use `$request->validated()` and `$fillable`.
- Route model binding without policy: `Route::get('/orders/{order}', fn(Order $order) => $order)` → IDOR unless scoped (`->scopeBindings()`, `$this->authorize('view', $order)`, `Gate`).
- Uploads: `$request->file('f')->move(public_path(...), $request->file('f')->getClientOriginalName())` (C13); validate with `'file' => 'required|file|mimes:jpg,png|max:5120'` and store with `store('uploads', 'private')`.
- `unserialize($request->...)`, `eval`, `shell_exec`/`exec`/`system`, `file_get_contents($userUrl)` (SSRF), `include $userPath`.
- `md5($password)`, `sha1`, `rand()`/`mt_rand()`/`uniqid()` for tokens (use `Str::random()` / `random_bytes`).

## Fix snippets
```php
// Validation + mass-assignment safe update with policy
public function update(UpdateOrderRequest $request, Order $order) {
    $this->authorize('update', $order);        // OrderPolicy@update checks $user->id === $order->user_id
    $order->update($request->validated());
    return new OrderResource($order);
}

// Rate limiter (AppServiceProvider::boot / bootstrap/app.php)
RateLimiter::for('login', fn (Request $r) => [
    Limit::perMinute(5)->by(Str::lower($r->input('email')).'|'.$r->ip()),
]);
// Route::post('/login', ...)->middleware('throttle:login');

// Security headers middleware
$response->headers->set('X-Content-Type-Options', 'nosniff');
$response->headers->set('X-Frame-Options', 'DENY');
$response->headers->set('Referrer-Policy', 'strict-origin-when-cross-origin');
$response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
```
Audit logging: `spatie/laravel-activitylog` or a dedicated `audit_logs` table written from model events/controllers. Dependency audit: `composer audit`.
