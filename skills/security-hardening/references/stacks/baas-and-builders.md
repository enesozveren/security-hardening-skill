# Backend-as-a-service and AI app builders: Supabase, Firebase, Appwrite, PocketBase, Convex, Lovable, Bolt, Replit, v0

Read with the control references (C11 in [identity-and-access.md](../controls/identity-and-access.md); C12, C18, C30 in [data-and-secrets.md](../controls/data-and-secrets.md)). In these stacks there is often **no server of your own**: the browser talks to the database directly, so the database rules *are* the authorization layer. A page, route guard or hidden admin menu protects nothing if the data behind it is readable.

## Phase 0: identify, then separate "visible" from "needs-verification"
Identify the builder and the hosting/DB services from the repo itself; do not ask the user unless the answer changes what you assess.
- Supabase: `supabase/` folder, `@supabase/supabase-js` / `@supabase/ssr`, `supabase/config.toml`, `supabase/migrations/*.sql`, `*.supabase.co` URLs.
- Firebase: `firebase.json`, `.firebaserc`, `firestore.rules`, `storage.rules`, `database.rules.json`, `firebase` / `firebase-admin` / `firebase-functions` dependencies.
- Builders: `lovable-tagger` in devDependencies or a `.lovable/` folder (Lovable); `.bolt/` folder (Bolt.new); `.replit`, `replit.nix` (Replit); `.cursor/`, `.windsurfrules` (editor-generated; says nothing about the stack). `components.json` plus shadcn/ui is **not** proof of v0 or any builder; it is a common library setup. A builder marker is never a finding by itself, and do not label a repo "AI-generated" on weak markers.
- What lives only in a dashboard (auth settings, key restrictions, bucket visibility, deployed rules that differ from the repo) cannot be seen. Record it as `needs-verification` with the exact place to look (given per service below), never as a pass or a fail.
- Repo rules can differ from what is deployed. Say "the rules file in the repo is X"; whether it is deployed is verification.

# Supabase

## Security model (do not report these)
- The **anon / publishable key** (`NEXT_PUBLIC_SUPABASE_ANON_KEY`, `VITE_SUPABASE_PUBLISHABLE_KEY`, `sb_publishable_...`, a JWT whose payload has `"role":"anon"`) and the project URL are public by design. Finding them in client code or a bundle is **not** a finding.
- **Row Level Security (RLS) is the real boundary.** The anon key plus the REST/GraphQL API lets anyone run any query the policies allow. RLS enabled with no policy means deny. RLS disabled on a table in an exposed schema (`public`) means anyone on the internet can read and write it.
- Server code using the `service_role` key bypasses RLS entirely: fine on a server, critical in a client.
- `auth.uid()` comes from the verified JWT. `user_metadata` claims are user-editable, `app_metadata` is not: role checks must use `app_metadata` or a server-side table.

## Where Supabase apps break
1. **RLS disabled or never enabled** (C18/C30/C11). In `supabase/migrations/*.sql`, every `create table public.x` needs `alter table public.x enable row level security` somewhere in the migration set. Tables created in the dashboard may not appear in migrations at all: if the repo has no migrations, the client's `.from('x')` calls show which tables are exposed and their policy state is `needs-verification` (dashboard: Database > Tables, "RLS disabled" badge; Authentication > Policies). Severity **high**, **critical** when the table holds personal, payment or other users' data. `alter table ... disable row level security` is the same finding.
2. **Permissive policies** (C11/C30):
   - `using (true)` on select of a table with private rows; `with check (true)` / `using (true)` on insert, update or delete; any write policy `to anon`, or a policy with no `to` role.
   - `auth.uid() is not null` or `auth.role() = 'authenticated'` as the **only** condition where rows belong to a user or tenant: any signed-in user (and anyone who can self-register) reads and edits everyone's rows. Needed: `auth.uid() = user_id` or a membership subquery.
   - `update` policy with `using` but no `with check`: a user can reassign `user_id` or change `role` / `is_admin` / `plan`. Sensitive columns need column privileges or a trigger.
   - Public read of a table that also holds sensitive columns (`email`, `phone`): use a view or a separate table. Public-by-design tables (blog, catalog) are fine; say so.
3. **`service_role` key in client code or a public env prefix** (C12), **critical**: `NEXT_PUBLIC_*SERVICE_ROLE*`, `VITE_*SERVICE_ROLE*`, `EXPO_PUBLIC_*SERVICE_ROLE*`, `createClient(url, 'eyJ...')` with a `"role":"service_role"` payload in a client file, `sb_secret_...` anywhere in the repo. Decode the JWT payload to tell anon from service_role; never print the value. Rotation is an owner action (Project Settings > API Keys).
4. **`security definer` functions** (C02/C11): they run with the owner's rights and ignore RLS. Exposed ones are callable by anyone as `POST /rest/v1/rpc/fn_name`. Check for authorization inside the body (`auth.uid()` compared to the target), `set search_path = ''` (or a fixed path), and `revoke execute ... from public, anon` plus a targeted grant; Postgres grants EXECUTE to PUBLIC by default. Views without `security_invoker = true` bypass the RLS of the underlying tables.
5. **Storage** (C13/C30): `insert into storage.buckets ... public = true` or `createBucket(..., { public: true })` for user documents; `storage.objects` policies that only check `bucket_id = 'x'` (no `auth.uid()::text = (storage.foldername(name))[1]` ownership) or that allow `anon` writes. Public buckets for avatars or marketing images are fine. Look for `file_size_limit` / `allowed_mime_types` on the bucket.
6. **Edge Functions** (C01/C02): `supabase functions deploy --no-verify-jwt` in scripts or CI, or `verify_jwt = false` under `[functions.name]` in `supabase/config.toml`. Legitimate for webhooks (Stripe) only if the function verifies the provider signature itself (C27). A function reading `SUPABASE_SERVICE_ROLE_KEY` is normal, but it must authorize the caller (C11) before using it. Also check `Access-Control-Allow-Origin: *` together with tokens.
7. **Auth settings outside the repo** (`needs-verification`, C01): `supabase/config.toml` `[auth]` only configures local dev (`enable_confirmations`, `otp_expiry`, `site_url`, `additional_redirect_urls`, `minimum_password_length`). Hosted values: Authentication > Sign In / Providers > Email (confirm email, OTP expiry and length), Authentication > URL Configuration (site URL, redirect allowlist: no `*`, no `http://` outside localhost), Authentication > Rate Limits, Authentication > Attack Protection (captcha). Open sign-up without confirmation plus "authenticated"-only policies equals anonymous full access.
8. **Anonymous sign-ins and Realtime** (C11): anonymous users get the `authenticated` role, so `auth.role() = 'authenticated'` does not mean "a real account". Realtime changes obey table RLS; private broadcast channels need policies on `realtime.messages`.
9. **Server-side session checks**: with `@supabase/ssr` authorize with `supabase.auth.getUser()`, not `getSession()` (reads an unverified cookie).

## How to check
- `grep -rniE "enable row level security|disable row level security|create table" supabase/migrations`, pair per table; `grep -rnE "using \(true\)|with check \(true\)|to anon|security definer" supabase/migrations`.
- `grep -nE "verify_jwt|\[functions|\[auth|additional_redirect_urls|enable_confirmations" supabase/config.toml`.
- Client: `grep -rnE "service_role|SERVICE_ROLE|sb_secret_" .` (skip `node_modules`), then `\.from\('|\.rpc\('|\.storage\.from\('` to list the tables, functions and buckets the browser touches. Each needs a policy.

## Fix snippets
```sql
alter table public.notes enable row level security;
create policy "notes_select_own" on public.notes for select to authenticated using ((select auth.uid()) = user_id);
create policy "notes_insert_own" on public.notes for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "notes_update_own" on public.notes for update to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "notes_delete_own" on public.notes for delete to authenticated using ((select auth.uid()) = user_id);

-- security definer: fixed search_path, explicit ownership check, no public execute
create or replace function public.close_ticket(ticket_id uuid) returns void
language plpgsql security definer set search_path = '' as $fn$
begin
  update public.tickets set status = 'closed' where id = ticket_id and owner_id = (select auth.uid());
end $fn$;
revoke execute on function public.close_ticket(uuid) from public, anon;
grant execute on function public.close_ticket(uuid) to authenticated;
```
Enabling RLS on a table the live app already uses can break it: write the migration, list the policies, and tell the owner to test the flows. Never run it against the user's production project.

# Firebase

## Security model (do not report these)
- The web config (`apiKey`, `authDomain`, `projectId`, `appId`) is public by design. An `apiKey` in client code is **not** a finding. Whether the key is restricted (Google Cloud Console > APIs & Services > Credentials > key > restrictions) and whether **App Check** is enforced (Firebase console > App Check > APIs) is `needs-verification`, not a vulnerability.
- **Security rules are the boundary** for Firestore, Realtime Database and Cloud Storage. The Admin SDK (server, Cloud Functions) bypasses them.

## Where Firebase apps break
1. **Open rules** (C18/C30/C11), **high**, **critical** with private data: `allow read, write: if true;`, `allow read: if true` on user collections, `match /{document=**} { allow read, write: if true; }`.
2. **Test-mode rules**: `allow read, write: if request.time < timestamp.date(2026, 12, 31);` is open to everyone until the date, then locks the app. It means the rules were never written; treat as open now.
3. **`request.auth != null` as the only check** where documents belong to users: any signed-in account (self sign-up, anonymous auth) reads and writes everyone's data. Needed: `request.auth.uid == resource.data.userId` or a `{userId}` path match, or a custom claim (`request.auth.token.admin == true`), never a role field the user can write on their own document.
4. **Writes without validation**: `allow create: if request.auth != null` with no `request.resource.data` checks lets users set `role`, `isAdmin`, `price`, `balance`. Use field allow-lists (`keys().hasOnly([...])`) and forbid changing privileged fields on update (C02/C03/C22).
5. **Realtime Database** (`database.rules.json`): `".read": true` / `".write": true` at the root or on user nodes; `"auth != null"` where ownership is needed; no `.validate`. The default test rules are open to the world.
6. **Storage** (`storage.rules`): `allow read, write: if true`; any-auth writes without `request.resource.size < N * 1024 * 1024` and `request.resource.contentType.matches('image/.*')` (C13); `match /users/{uid}/{file=**}` that does not check `request.auth.uid == uid`.
7. **Admin SDK credentials** (C12), **critical**: a service-account JSON (`"type": "service_account"` with `private_key`) in the repo or bundled in client code; `serviceAccountKey.json`, `*-firebase-adminsdk-*.json`; `FIREBASE_PRIVATE_KEY` under a public env prefix. Rotation: Google Cloud Console > IAM & Admin > Service Accounts > Keys.
8. **Cloud Functions** (C01/C02/C11): `onCall` without a `request.auth` (v2) / `context.auth` (v1) check and without `enforceAppCheck`; `onRequest` handlers with no `verifyIdToken`, `cors: true`, or unsigned webhooks. In callables take the uid from `auth`, never from the payload.
9. **`firebase.json`** (C15/C32): `hosting.headers` is where security headers go (CSP, HSTS, `X-Content-Type-Options`); missing ones are `hardening`. `"public": "."` publishes the whole project folder including `.env` and rules; rewrites may expose function URLs.
10. **Auth settings** (`needs-verification`, C01): Firebase console > Authentication > Settings > Authorized domains; Sign-in method (anonymous, email enumeration protection); password policy.

## Fix snippets
```
// firestore.rules
rules_version = '2';
service cloud.firestore {
  match /databases/{db}/documents {
    match /users/{uid} {
      allow read: if request.auth != null && request.auth.uid == uid;
      allow create: if request.auth.uid == uid && request.resource.data.keys().hasOnly(['displayName', 'bio']);
      allow update: if request.auth.uid == uid && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['role', 'plan']);
    }
    match /{document=**} { allow read, write: if false; }
  }
}
```
```json
{ "rules": { "users": { "$uid": { ".read": "$uid === auth.uid", ".write": "$uid === auth.uid", ".validate": "newData.hasChildren(['name'])" } } } }
```

# Other BaaS, briefly
- **Appwrite**: collection or bucket permissions with `Role.any()` on read are public; on create/update/delete they are an open write (C11/C30). Prefer `Role.user(id)` / `Role.team(...)` with document security. Broad-scope API keys in client code are C12. Console: Databases > collection > Settings > Permissions.
- **PocketBase**: collection API rules (`listRule`, `viewRule`, `createRule`, `updateRule`, `deleteRule`): an **empty string means public**, `null` means admin only. See `pb_migrations/*.js` or `pb_schema.json`. `@request.auth.id != ""` alone is the "any signed-in user" smell. Check `pb_data/` is not committed and the admin UI is not public.
- **Convex**: every `query` / `mutation` / `action` is a public endpoint and must call `ctx.auth.getUserIdentity()` and check ownership (`doc.userId === identity.subject`). `internal*` functions are not client-callable; a sensitive operation exported as a public function is the finding. Arguments need `v.*` validators.
- **Clerk / Auth0 used only in the UI**: `<SignedIn>`, `useUser()`, `<Protect>` and client route guards only hide UI. The API, DB call or server function behind them must verify the session/JWT server-side (`auth()` from `@clerk/nextjs/server`, JWKS verification). A DB rule or function that trusts a client-supplied user id is C11. Clerk `sk_` keys and Auth0 client secrets in client code are C12.

# Vibe-coded apps (Lovable, Bolt.new, Replit, v0, Cursor/Windsurf output)
The tool is not the vulnerability; its typical output is. Hunt these patterns and rate each on what you can prove.
1. **Authorization only in the client** (C02/C11/C30): `if (user.role === 'admin')` around a component, `/admin` routes guarded by client code, an `isAdmin` flag in `localStorage`, while the table behind it has `using (true)` or no RLS. Prove it with the policy or rule, not the UI. Roles kept in a user-editable table or `user_metadata` are privilege escalation.
2. **Prices, discounts and credits computed in the browser** (C22): `total = items.reduce(...)` sent to checkout or written to the DB; `plan: 'pro'` set from the client after a redirect instead of a verified Stripe webhook; coupon validity checked in JS only.
3. **Secrets in the client** (C12/C28): `import.meta.env.VITE_OPENAI_API_KEY`, `VITE_STRIPE_SECRET_KEY`, `new OpenAI({ apiKey, dangerouslyAllowBrowser: true })`, `Authorization: Bearer sk-...` in a component's `fetch`. Anything with `VITE_` / `NEXT_PUBLIC_` / `EXPO_PUBLIC_` / `REACT_APP_` is public; only publishable keys (Stripe `pk_`, Supabase anon, Firebase web config, referrer-restricted Maps keys) belong there. Browser-side LLM calls also mean unauthenticated cost abuse (C10/C28): move them behind an authenticated server function with quotas.
4. **`.env` committed by the tool** (C12): `git ls-files | grep -E "(^|/)\.env"` and history (`scan.mjs --history`). Builders often commit `.env` with live Supabase/Stripe keys because `.gitignore` lacks the entry. Public repo plus live key is a rotation, not a cleanup.
5. **Permissive generated RLS/rules**: "fix permission denied" iterations end in `using (true)` / `allow read, write: if true`. Read the whole policy set, not one policy.
6. **No server-side validation** (C03): checks exist only as form `required` or zod in the component; the DB accepts anything (no CHECK constraints, no `hasOnly`, no length limits). Also mass assignment: `.update(formData)` / `.upsert(body)` writes whatever fields arrive, including `role`.
7. **Debug and preview exposure** (C32): public preview deployments with real data (`*.lovable.app`, `*.replit.app`, `*.bolt.host`, Vercel previews), `console.log` of tokens and user objects, debug routes, "reset database" or seed endpoints, source maps. Whether the deployment is public is `needs-verification` (builder's Publish/Share settings; Replit: Deployments > Settings).
8. **Unused leftovers** (C33/C17): packages added for one attempt and never imported, duplicate auth libraries, `lovable-tagger` in production builds, `"*"` or `latest` versions, no lockfile. Check real imports before flagging; unused-but-installed is `hardening` unless the package is vulnerable or suspicious.
9. **Functions copied from templates**: `Access-Control-Allow-Origin: *` with credentials, `verify_jwt = false`, user id taken from the request body (C11), error responses returning `error.message` or a stack (C14).

# False positives and calibration
- Anon key, Supabase URL, Firebase `apiKey` / `appId`, Stripe `pk_`, Clerk publishable key in client code: public by design, never a finding.
- RLS enabled with **no policies** is closed, not open (a broken feature at most).
- `using (true)` on select for genuinely public content with no sensitive columns is fine. `with check (true)` on an insert-only contact-form table is acceptable if there is no select policy and abuse is rate-limited (C10).
- `security definer` in a trigger function that is not exposed (non-exposed schema, or execute revoked) is low risk. `verify_jwt = false` on a signature-verified webhook is fine.
- Local-dev values in `config.toml` (`site_url = "http://localhost:3000"`) are not production findings.
- Builder markers, `components.json` and AI-style code are never findings by themselves.
- Anything not visible in the repo (hosted auth settings, deployed rules, key restrictions, App Check, bucket and preview visibility) is `needs-verification` with the dashboard path above, severity stated as "if confirmed".

# Severity guide for this stack
| Situation | Severity | Class |
|---|---|---|
| `service_role` / `sb_secret_` / Admin SDK key in client code, public env var or committed file | critical | vulnerability (C12) |
| RLS off or `using (true)` / `if true` on a table or collection with personal, payment or cross-user data | critical / high | vulnerability (C18/C30/C11) |
| Any-signed-in-user policy where rows have an owner or tenant | high | vulnerability (C11/C30) |
| Public write (`to anon`, `allow write: if true`) on non-sensitive, rate-limited data | medium | missing-control |
| `security definer` RPC without caller check, public bucket with user documents | high | vulnerability |
| `verify_jwt = false` without signature verification | high | vulnerability (C01/C02) |
| Hosted auth settings, key restrictions, App Check, deployed rules, preview visibility | per impact "if confirmed" | needs-verification |
| Missing hosting headers, leftover packages, builder marker | low / info | hardening |

# Evidence checklist per finding
- Name the table, collection or path, the policy or rule text (quote the line, not a paraphrase), and the migration/rules file with line number.
- State who can reach it: anonymous, any signed-in user, owner only. That sentence decides the severity.
- For client-side secrets give the file and variable name, the prefix that makes it public, and the first 4 characters of the value at most.
- For "RLS missing", show the `create table` and prove no `enable row level security` exists for it in any migration; if migrations are absent, report needs-verification instead.
- For client-only authorization, give both halves: the guarded UI and the open data path behind it.

# Fixing in harden mode
- Write new migrations (`supabase/migrations/<timestamp>_<name>.sql`) or edit the rules files; never edit applied migrations in place and never run `supabase db push`, `firebase deploy` or SQL against the user's real project.
- Move server-only secrets to server env, rename the public-prefixed variable, add `import 'server-only'` where the framework supports it, and tell the owner to rotate the key (owner action; the repo fix does not unleak it).
- Prices, role changes and plan upgrades move into a server function or a `security definer` RPC that derives the user from `auth.uid()` and the price from the database. Keep the UI change minimal.
- Test what you can without the cloud: Supabase `supabase test db` (pgTAP) and the Firebase emulator rules unit-testing library run locally if installed; otherwise state that the policies were reviewed, not executed.

- Re-scan after fixing: the BaaS rule pack should no longer fire, and every .from()/.rpc()/bucket the client uses must map to a policy you can quote.
