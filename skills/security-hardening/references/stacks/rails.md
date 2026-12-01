# Ruby on Rails (6.1 – 8.x)

Rails is secure-by-default in many places; findings here are mostly **code that steps around a default**. Read Gemfile.lock for the Rails and Ruby versions first (C17): EOL branches get no security patches.

## Defaults that protect you (do not report unless disabled)
| Concern | Default | Where it is switched off |
|---|---|---|
| CSRF (C06) | `protect_from_forgery with: :exception` is on in `ActionController::Base` for new apps (`default_protect_from_forgery`, 5.2+) | `skip_forgery_protection`, `protect_from_forgery with: :null_session` on cookie-authenticated controllers, `allow_forgery_protection = false` outside test env |
| XSS (C05) | ERB escapes `<%= %>`; helpers escape attributes | `raw`, `.html_safe`, `<%== %>`, `sanitize` with custom `tags:`/`attributes:`, `content_tag` with unescaped string, `link_to` with a user-controlled `javascript:` href, `render inline:`, `render html:` |
| SQL (C04) | hash / placeholder conditions are parameterized | string interpolation (see sinks) |
| Mass assignment (C02) | strong parameters: unpermitted keys dropped | `permit!`, `params.to_unsafe_h`, `to_unsafe_hash`, overly wide `permit` |
| Cookies (C09) | session cookie HttpOnly, `SameSite=Lax` (6.1+), encrypted (AES-GCM) | plain `cookies[:x] = ...` carrying identity or role (client-controlled; use `cookies.signed` or `cookies.encrypted`) |
| DNS rebinding | `config.hosts` allowlist in development | `config.hosts.clear` |
| Clickjacking/nosniff (C15) | `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy` via `default_headers` | `config.action_dispatch.default_headers = {}` or overridden |
| Param filtering (C16) | `filter_parameters` covers `passw`, `secret`, `token`, `_key`, `crypt`, `salt`, `certificate`, `otp`, `ssn` | trimmed list; app-specific names (iban, card_number) are not covered |
| Error pages (C14) | production shows static `public/500.html`; `consider_all_requests_local = false` | `consider_all_requests_local = true` in production.rb |
| Password hashing (C26) | `has_secure_password` = bcrypt | custom MD5/SHA1 digests |

## Where code steps around defaults (sinks to grep)
- **SQL (C04)**: `where("name = '#{x}'")`, `find_by_sql("...#{}")`, `connection.execute("...#{}")`, `exists?("...#{}")`, `joins/group/having/select/from/lock("#{}")`. Safe: `where(name: x)`, `where("name = ?", x)`, `where("name = :n", n: x)`. `order(params[:sort])`, `reorder`, `pluck(params[:col])`, `select(params[:f])`, `group(params[:g])` accept raw SQL fragments (column-name and function injection; Rails 6.1+ rejects only some forms): allowlist columns and direction. `where(params[:filter])` with an attacker-chosen hash lets callers filter on any column (data oracle, C11). Use `sanitize_sql_like` for LIKE.
- **Mass assignment (C02)**: `params.permit!`, `permit(:role, :admin, :tenant_id, :user_id, :owner_id)`, `params.to_unsafe_h`, `Model.new(params.to_unsafe_h)`, `update_attribute`, `assign_attributes` with a raw JSON hash, `accepts_nested_attributes_for` with `allow_destroy: true` and no `limit`.
- **Command / code (C24)**: backticks, `system("..#{}")` (single-string form; array form `system("ls", x)` is safe), `exec`, `%x()`, `Open3` with one string, `open("|cmd")` / `Kernel#open(params[:f])` (pipe execution), `eval`, `instance_eval`, `send(params[:m])`, `public_send`, `constantize`/`safe_constantize` on params (arbitrary class instantiation), `ERB.new(user_str).result` (SSTI), `render inline:`.
- **Deserialization (C24)**: `YAML.load`/`Psych.load` on untrusted data (Psych 4 / Ruby 3.1+ `load` is safe-by-default, but `unsafe_load` and wide `permitted_classes:` are not; Ruby < 3.1 is unsafe), `Marshal.load` on cookies/Redis/params/shared cache, `cookies_serializer = :marshal` (use `:json`), `JSON.load` (use `JSON.parse`), `Oj.load` in object mode, Nokogiri with `noent`/`dtdload` (XXE; the default is safe).
- **SSRF (C23)**: `URI.open(url)`/`open(url)` (open-uri), `Net::HTTP.get(URI(params[:u]))`, Faraday/HTTParty/RestClient/Typhoeus with user URLs, webhook delivery URLs, avatar/image fetchers, link previews. Fix with the `ssrf_filter` gem or resolve-and-pin plus private-range deny; a hostname regex is not enough.
- **Open redirect (C03)**: `redirect_to params[:next]`, `redirect_to request.referer`. `config.action_controller.raise_on_open_redirects = true` (7.0 `load_defaults`) raises on external hosts; otherwise use `allow_other_host: false` or a path allowlist.
- **Files (C25/C13)**: `send_file params[:path]`, `send_data File.read(...)`, `render file: params[:t]`, `render template: params[:t]`/`render params[:action]` (template path traversal), `File.join(base, params[:n])`, `Rails.root.join(params[:x])` (join does not confine), `Dir.glob`. Fix: `File.basename`, `File.expand_path` then `start_with?(base + File::SEPARATOR)`, or map IDs to server-side records.
- **XSS (C05)**: `html_safe`, `raw(`, `<%==`, `sanitize(` with widened options, `content_tag(... user)`, `link_to user_url`, JSON in `<script>` via `@data.to_json.html_safe` (use `json_escape`), `render plain:` served as HTML, Turbo Stream with raw HTML, ActionText content rendered with a widened allowlist.
- **Crypto (C26)**: `Digest::MD5/SHA1` for passwords or tokens, `rand` for tokens (use `SecureRandom.hex`), `==` on tokens (use `ActiveSupport::SecurityUtils.secure_compare`), static `secret_key_base`.

## Authentication and sessions (C01/C21)
- **Devise** (`config/initializers/devise.rb`): `config.stretches` (bcrypt cost; 1 is acceptable in test env only), `password_length`, `:lockable` (`maximum_attempts`, `unlock_strategy`, C10), `:confirmable`, `:timeoutable` (`timeout_in`), `expire_all_remember_me_on_sign_out = true`, `config.paranoid = true` (no account enumeration on reset/unlock), `reset_password_within` (6h or less), `expire_on_password_change`. Custom `RegistrationsController`/`SessionsController` need `configure_permitted_parameters` limited to safe keys (`role` is a mass-assignment spot).
- Hand-rolled auth: `session[:user_id] = id` without `reset_session` first (session fixation, C21); reset tokens stored plaintext or reusable (store a digest, expire, single-use; Rails 7.1+ `generates_token_for` is good); `has_secure_password` without a max length (bcrypt truncates at 72 bytes); different messages for unknown email vs wrong password.
- JWT (`jwt` gem): `JWT.decode(token, nil, false)` (verification off), missing `algorithm:` option.
- Session store (`config/initializers/session_store.rb`): `cookie_store` with `secure: true`, `httponly: true`, `same_site: :lax`, `expire_after`. A stolen cookie-store session stays valid until `secret_key_base` rotates, so logout does not revoke it (note for C21); `:active_record_store`/Redis stores allow revocation.

## Cookies, transport, headers (C08/C09/C15)
- `cookies[:x] = { value: v, httponly: true, secure: Rails.env.production?, same_site: :lax }`. `cookies.signed` is tamper-proof but readable; `cookies.encrypted` is confidential and tamper-proof. `config.force_ssl = true` also marks cookies secure.
- `production.rb`: `config.force_ssl = true` (redirect, HSTS 1 year, secure cookies). Behind a TLS-terminating proxy set `config.assume_ssl = true` (7.1+) and ensure the proxy sends `X-Forwarded-Proto`; redirect loops are why teams switch force_ssl off, so check for that. `ssl_options: { redirect: { exclude: ->(r) { r.path == "/up" } } }` for health checks is a false positive.
- `config/initializers/content_security_policy.rb` is **all comments by default**: a commented file means no CSP (C15). Minimal: `default_src :self`, `script_src :self`, `object_src :none`, `base_uri :none`, `frame_ancestors :none`, plus `config.content_security_policy_nonce_generator = ->(r) { SecureRandom.base64(16) }` and `nonce_directives = %w[script-src]`. `:unsafe_inline`/`:unsafe_eval` in `script_src` defeats it; `content_security_policy_report_only = true` left on means not enforced.
- CORS (C07): `rack-cors` with `origins '*'` plus `credentials: true`, `origins /.*/`, unanchored regexes that reflect origin.

## Secrets (C12)
`config/credentials.yml.enc` is encrypted; `config/master.key` and `config/credentials/*.key` must be gitignored (`git ls-files | grep key`, also check history). A leaked `secret_key_base` allows cookie forgery and, with Marshal cookies, RCE: rotate. Grep for `ENV.fetch('X', 'hardcoded')`, `secret_key_base` literals in `secrets.yml`/`application.rb`, committed `.env` (dotenv-rails), `database.yml` with a production password. `RAILS_MASTER_KEY` belongs in the deploy secret store, not Dockerfile `ENV`/`ARG` (C32). `credentials.dig` of a missing key returns nil silently (fail-open JWT secret): prefer `credentials.fetch`.

## Active Storage and uploads (C13)
Active Storage validates nothing by default: no type, size or count limit. Add validators (`active_storage_validations` or custom `content_type`/`byte_size` checks); `content_type` is client-declared, Marcel sniffs on analysis only. `config.active_storage.content_types_to_serve_as_binary` and `content_types_allowed_inline` keep SVG/HTML from rendering inline; removing them from the binary list enables stored XSS. Variants run ImageMagick/libvips on untrusted images (keep patched). Direct uploads: bucket private, `urls_expire_in` short, bucket CORS scoped, and blob ownership checked when attaching by `signed_id` (attaching another tenant's blob, C11). Default `rails_blob_path` redirect URLs are unauthenticated; for private files use `resolve_model_to_route = :rails_storage_proxy` with an authenticated controller. CarrierWave/Shrine: `extension_allowlist`, Shrine `validation_helpers`, storage outside `public/`.

## Authorization (C02/C11)
- **Pundit**: `after_action :verify_authorized` (and `verify_policy_scoped` on index) in `ApplicationController`; `skip_authorization`/`skip_policy_scope` need a reason; `Model.find(params[:id])` instead of `policy_scope(Model).find` is IDOR; policies like `def update? = user.present?`.
- **CanCanCan**: `load_and_authorize_resource` or `check_authorization` in ApplicationController; `can :manage, :all` for non-admins; `skip_authorize_resource`, `only:` lists missing actions; scope with `accessible_by(current_ability)`.
- **`skip_before_action` traps**: `skip_before_action :authenticate_user!` / `:verify_authenticity_token` / `:require_login` on a whole controller or with `only:`/`except:`. List the skipped actions and confirm each is meant to be public. `skip_before_action ..., except: [:show]` makes every future action public. `before_action ..., only: [...]` misses new actions: prefer deny-by-default in ApplicationController with explicit opt-outs. `ActionController::API` controllers have no CSRF and no helpers; check token auth is applied.
- IDOR (C11): `Model.find(params[:id])` instead of `current_user.models.find(params[:id])`; nested routes where the parent is authorized but the child id is not scoped (`Comment.find(params[:id])` under `/posts/:post_id/comments/:id`); GraphQL resolvers with `Model.find(id)` (C27).
- Admin UIs mounted in production with weak or no auth: ActiveAdmin, RailsAdmin, Administrate, Avo, `mission_control-jobs`, PgHero, Flipper UI, Blazer (runs raw SQL by design), `letter_opener_web`, `/rails/mailers`.

## Rate limiting and abuse (C10/C29)
Rails 7.2+ `rate_limit to: 10, within: 3.minutes, only: :create` (cache-backed; needs a shared cache store across processes). **rack-attack** (`config/initializers/rack_attack.rb`): throttles on login, password reset, signup, API by IP and by lowercased email param; `Rack::Attack.cache.store` must be shared (Redis); a per-process MemoryStore makes limits per worker. `request.ip` spoofable via `X-Forwarded-For` when exposed directly (`config.action_dispatch.trusted_proxies`). Also: clamp `per_page`, unbounded `.all` exports, `Regexp.timeout = 1` (Ruby 3.2+), `Rack::Timeout`, `config.action_dispatch.max_param_depth`.

## Action Cable, Sidekiq, jobs (C27)
- **Action Cable**: `ApplicationCable::Connection#connect` must `reject_unauthorized_connection` unless a user is identified; `config.action_cable.allowed_request_origins` set (not `disable_request_forgery_protection = true`); each channel's `subscribed` authorizes (`reject unless ...`); `stream_from "room_#{params[:id]}"` with a client-chosen name is IDOR (use `stream_for record` after authorization); channel action methods get arbitrary `data`: validate, and scope `Model.find(data['id'])`.
- **Sidekiq Web / GoodJob / Solid Queue UI** mounted without auth (`mount Sidekiq::Web` outside an `authenticate :user, ->(u) { u.admin? }` block or a secure-compared Basic auth) exposes job arguments (PII, tokens) and allows delete/retry.
- **Job payload trust**: arguments are JSON in Redis; anyone who can write to Redis (exposed 6379, no auth, C32) can enqueue arbitrary jobs. Jobs that take file paths, URLs, shell fragments, SQL or class names (then `constantize`) are sinks. Pass record IDs (GlobalID), re-check authorization and tenant in `perform`, never pass secrets as args (they land in logs, UI, Redis).
- Webhooks: `skip_forgery_protection` on the webhook controller is expected, but signature verification (`Stripe::Webhook.construct_event`, HMAC with `secure_compare`, timestamp tolerance) and idempotency must exist.

## Multi-tenancy (C30)
- **acts_as_tenant**: tenant must come from the authenticated user's membership (`set_current_tenant_through_filter`), not a header/param/subdomain alone; models missing `acts_as_tenant :account` are unscoped silently; check `ActsAsTenant.without_tenant`, `unscoped`, `unscope(where: ...)`, `find_by_sql`, raw SQL, background jobs, and `config.require_tenant = true`.
- **apartment / ros-apartment** (schema-per-tenant): `Apartment::Tenant.switch!` leaks to the next request or job on that thread: use the block form `switch(tenant) { }`; elevator resolves from the authenticated session; `excluded_models` correct.
- Cache keys (`Rails.cache.fetch("report")`), Active Storage keys and search indexes must include the tenant.

## Logging, errors, dependencies (C14/C16/C17/C33)
- C16: extend `config.filter_parameters` with app names (`:iban, :card_number, :cvv, :authorization`); `config.log_level = :debug` in production logs SQL binds; `logger.info params.inspect` / `user.inspect`; Sentry/Bugsnag `send_default_pii` and request body capture; Active Record Encryption (7.0+) for PII columns.
- C14: `consider_all_requests_local = false`; custom `exceptions_app` must not render `exception.message`; `rescue => e; render json: { error: e.message, backtrace: e.backtrace }`; `rescue_from StandardError` turning authorization errors into 200s; `better_errors`/`web-console`/`binding_of_caller` outside the `development` group (RCE console).
- C17/C33: `bundle audit check --update` (bundler-audit) on Gemfile.lock; `brakeman -q --no-pager` (SQL, XSS, mass assignment, redirects, `permit!`, `YAML.load`, dynamic render paths; read `config/brakeman.ignore`, ignored warnings are not proof of safety); EOL Ruby (3.1 and older) and Rails (< 7.1 as of this writing). Gemfile `git:`/`github:` sources without a pinned `ref`, multiple global `source` lines (dependency confusion), missing Gemfile.lock, no Dependabot/Renovate. If bundler-audit or Brakeman is not installed, record it as not run in the ledger; do not report clean.

## Common false positives
- `html_safe` on a literal or output already passed through `sanitize`/`ERB::Util.h`/`safe_join`; `t('.key_html')` translations (the `_html` suffix escapes interpolations).
- `skip_forgery_protection` / `:null_session` on JSON API controllers that authenticate only with an `Authorization` header (no cookies).
- `where("created_at > ?", x)`, `where("lower(email) = ?", e.downcase)`, `where("id IN (?)", ids)`; `order(Arel.sql("constant"))`; `order(col)` where `col` comes from an allowlist method.
- `permit!` in seeds/console-only scripts; `to_unsafe_h` followed by `slice`/`except`.
- `Marshal.load`/`YAML.unsafe_load` on files the app writes itself or fixtures; `YAML.load_file` of committed `config/*.yml`.
- `send_file Rails.root.join('public', 'x.pdf')` with constants; `open(` on a literal URL.
- `force_ssl = false` in development/test.rb; Devise `stretches = 1` in test env; `ENV['X'] || 'dev-secret'` guarded by `Rails.env.development?`.
- Intentionally public: `/up` health check, `PagesController#home`, Devise session/password/registration controllers.

## Fix snippets
```ruby
# ApplicationController: deny by default
class ApplicationController < ActionController::Base
  protect_from_forgery with: :exception
  before_action :authenticate_user!
  after_action :verify_authorized, unless: :devise_controller?        # Pundit
end

# SQL: allowlisted ordering
SORTS = { "name" => "users.name", "created" => "users.created_at" }.freeze
dir = params[:dir] == "asc" ? "ASC" : "DESC"
scope = scope.order(Arel.sql("#{SORTS.fetch(params[:sort], 'users.created_at')} #{dir}"))

# Ownership scoping (404 on others' records)
@invoice = current_user.invoices.find(params[:id])

# Strong params without privileged keys (role, tenant_id set server-side)
params.require(:user).permit(:name, :email)

# Safe file serving
path = File.expand_path(File.join(BASE, File.basename(params[:name])))
head :not_found and return unless path.start_with?(BASE + File::SEPARATOR) && File.file?(path)
send_file path, disposition: "attachment"

# production.rb / initializers
config.force_ssl = true
config.consider_all_requests_local = false
config.action_controller.raise_on_open_redirects = true
config.filter_parameters += %i[ssn iban card_number cvv authorization]

# rack-attack
Rack::Attack.cache.store = ActiveSupport::Cache::RedisCacheStore.new(url: ENV.fetch("REDIS_URL"))
Rack::Attack.throttle("logins/ip", limit: 10, period: 60) { |r| r.ip if r.post? && r.path == "/users/sign_in" }
Rack::Attack.throttle("logins/email", limit: 5, period: 60) { |r| r.params.dig("user", "email").to_s.downcase.presence if r.post? && r.path == "/users/sign_in" }

# Sidekiq UI behind admin auth (routes.rb)
authenticate :user, ->(u) { u.admin? } do
  mount Sidekiq::Web => "/sidekiq"
end

# SSRF-safe fetch
require "ssrf_filter"
SsrfFilter.get(url, max_redirects: 3)
```
