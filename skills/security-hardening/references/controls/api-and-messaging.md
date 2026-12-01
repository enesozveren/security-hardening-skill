# API and messaging controls

C27 API & messaging surfaces

C27 covers every entry point that is not a plain REST route: GraphQL, WebSocket / SSE / Socket.IO, gRPC / RPC / tRPC, inbound webhooks, message-queue and background consumers, and custom TCP/UDP protocols. These surfaces are routinely missed because the usual middleware (auth, CSRF, rate limits, validation) is attached to the HTTP router and never reaches them. The assessment question is always the same: **does the check that protects the equivalent REST endpoint also run here, per operation and per message?**

## Contents
- [C27 API & messaging surfaces](#c27-api--messaging-surfaces)
  - [Surface inventory](#surface-inventory)
  - [GraphQL](#graphql)
  - [WebSocket, SSE and Socket.IO](#websocket-sse-and-socketio)
  - [gRPC, RPC and tRPC](#grpc-rpc-and-trpc)
  - [Inbound webhooks](#inbound-webhooks)
  - [Message queues and background consumers](#message-queues-and-background-consumers)
  - [Custom TCP/UDP protocols and framing](#custom-tcpudp-protocols-and-framing)

---

## C27 API & messaging surfaces

### Surface inventory
Before assessing, list every surface that exists (inventory hints in the scanner notes). For each one record: who can connect (anonymous / user / service), the authenticating mechanism, where authorization happens (transport layer, per operation, per message), and which REST equivalent it duplicates. A surface with no recorded authorization point is a candidate finding, not a pass. Mark the control `not-applicable` only when none of the six surface families exists.

### Pass criteria (all surfaces)
- Authentication is enforced at connection / request time on the server, and the resulting principal (not a client-supplied field) is what later authorization uses.
- Authorization runs **per operation / per field / per message / per job**, with the same rules as the REST path for the same action. Transport-level auth ("the socket is open, so the user is logged in") is not authorization.
- Input is validated against a schema at the boundary, size-limited, and treated as hostile even when the sender is "internal".
- Resource limits exist: payload size, depth/complexity, concurrency, message rate, timeouts. See C29 for the availability side; C27 owns the protocol-specific limits.
- Secrets used to verify or authenticate (webhook signing secrets, broker credentials) come from configuration (C12), not source.

### How to check (all surfaces)
1. Build the surface table above from the inventory; do not start from the code you happen to open first.
2. For every surface find the **registration point** (where the endpoint, gateway, consumer or listener is created) and the **auth point**. Compare against the REST router: an auth middleware attached with `app.use('/api', auth)` does not cover `/graphql` mounted elsewhere, a Socket.IO server created with `new Server(httpServer)`, or a queue worker started from `main`.
3. Pick the single most sensitive action (change email, delete, export, pay, admin) and trace it through each surface. If REST requires ownership/role and the alternative surface does not, that is the finding (typically C02/C11 as the root control, C27 as related).
4. Read error and failure paths: what a consumer does with a message it cannot parse, what a socket does after the session is revoked.

---

### GraphQL

#### Pass criteria
- **Object- and field-level authorization lives in resolvers or a shared policy layer** (graphql-shield, `@auth` directive implemented server-side, NestJS guards on resolvers, Pothos/Nexus authScopes, Hasura permission rules), never only in the client. Every resolver taking an id (`user(id:)`, `order(id:)`, `node(id:)`, `Query.search`) scopes by the caller, as in C11. Mutations and nested fields are protected as well as root queries: a field like `user.email` or `order.customer { ... }` reachable through a relation must not bypass the root-level check.
- **Query cost is bounded**: maximum depth, a complexity/cost budget, a cap on aliases and on batched operations (array-of-operations requests), and a limit on directives/tokens. List fields have a mandatory `first`/`limit` with a hard maximum.
- **Introspection and playground/GraphiQL are off in production** (hardening, not a vulnerability by itself). Field-suggestion ("Did you mean") leakage is disabled where the server supports it.
- **Errors are masked**: stack traces, SQL, and resolver paths do not reach the client (`formatError`/`maskedErrors`/`includeStacktraceInErrorResponses: false`).
- **CSRF**: cookie-authenticated GraphQL accepts only `POST` with `Content-Type: application/json` (or has the CSRF-prevention features of the server enabled). GET queries and `application/x-www-form-urlencoded` / `multipart/form-data` bodies are rejected for mutations; otherwise a cross-site form can fire a mutation with the victim's cookie. Cross-reference C06.
- **N+1 is controlled** (DataLoader / batching / joins). It matters as availability: an unbatched nested list turns one request into thousands of queries. DataLoader instances are created **per request**, never module-global, or they leak data between users through the cache.
- File upload mutations (graphql-upload / multipart spec) are size-limited and covered by C13.
- Persisted queries / operation allowlists are used when the API is consumed only by first-party clients (strong hardening; not required for public APIs).

#### How to check
1. Find the server: `ApolloServer`, `@apollo/server`, `graphql-yoga`, `createYoga`, `express-graphql`/`graphql-http`, `mercurius`, `@nestjs/graphql` (`GraphQLModule.forRoot`), `graphene`, `strawberry`, `ariadne`, `graphql-ruby`, `HotChocolate` (`AddGraphQLServer`), `gqlgen`, `graphql-java`, `Hasura` (metadata YAML, `HASURA_GRAPHQL_*` env), PostGraphile/Postgraphile, `@graphql-tools`.
2. Introspection settings: `introspection: false` / `introspection: process.env.NODE_ENV !== 'production'` (Apollo), `NoSchemaIntrospectionCustomRule` / `@graphql-yoga/plugin-disable-introspection` / `useDisableIntrospection` (Yoga), `HASURA_GRAPHQL_ENABLE_CONSOLE` and `HASURA_GRAPHQL_DEV_MODE` (must be false in prod), `AddIntrospectionAllowedRule` / `DisableIntrospection` (HotChocolate), `MaxDepth` and `MaxExecutionDepth`, Strawberry `DisableIntrospection` / `QueryDepthLimiter`, graphene `depth-limit` middleware. Note the NODE_ENV trap: Apollo Server 4 already disables introspection only when `NODE_ENV=production` — if deployment never sets it, introspection is on.
3. Depth and cost: `graphql-depth-limit`, `graphql-query-complexity`, `@escape.tech/graphql-armor`, `validationRules: [...]`, Apollo `@apollo/server` plugins, Yoga `useDepthLimit`, Hasura `HASURA_GRAPHQL_*` node limits and `query_depth`/`rate_limit` in the allow list, HotChocolate `AddMaxExecutionDepthRule`, `ModifyRequestOptions(o => o.Complexity...)`, Strawberry `MaxTokensLimiter`/`QueryDepthLimiter`. Absence of every one of these on a public GraphQL endpoint is the gap.
4. Batching and aliases: Apollo `allowBatchedHttpRequests` (off by default in v4; check v3 `batch`), Yoga `batching: true`, alias counting via graphql-armor `maxAliases`. Rate limiting applied to **HTTP requests** is defeated by aliasing 500 login/OTP mutations into one request, so rate limits on sensitive mutations (login, OTP verify, password reset, invite) must be cost-based or per-operation (C10).
5. Authorization: read the resolver map. For each type with sensitive fields, check how the parent resolver authorizes and whether child resolvers re-check. Look for `context.user` that is read but never compared with the argument. In Hasura, review permission rules per table and role: `check: {}`/`filter: {}` (empty = unrestricted) for a non-admin role, and `x-hasura-role` coming from a client header instead of a verified JWT/webhook claim.
6. Mutations on `*Input` types: input objects that mirror the whole database model (`UpdateUserInput` containing `role`, `isAdmin`, `tenantId`) are mass assignment (C02).
7. CSRF: search for `csrfPrevention` (Apollo Server 3.7+/4 default true), `graphql-upload` with `CSRF`, Yoga `useCSRFPrevention`, Hasura relies on `Authorization` headers rather than cookies by default. If the app authenticates GraphQL with a cookie and GET execution or `urlencoded` bodies are enabled, report.
8. Error masking: `formatError`, `includeStacktraceInErrorResponses`, `maskedErrors` (Yoga default masks unexpected errors), `debug: true`, `ExposeExceptionDetails` / `IncludeExceptionDetails` (HotChocolate), `DEBUG=True` in graphene/Django.
9. Subscriptions: GraphQL subscriptions over `graphql-ws` / `subscriptions-transport-ws` are WebSocket surfaces; apply the WebSocket section too (auth at `onConnect`, per-subscription authorization).

#### False-positive traps
- Introspection on for an API that is **intentionally public** (documented public GraphQL API) is not a finding; it is a hardening note at most. On an internal-client-only API it is `hardening`/low.
- Apollo Server 4 and Yoga mask or hide a lot by default; read the version before reporting missing masking or CSRF prevention. `csrfPrevention` defaults to true in Apollo Server 4.
- Hasura admin secret **in server-side env** is normal; the finding is the admin secret used from browser code, or the console enabled in production with the admin secret set to a weak/default value.
- A depth limit alone does not stop wide queries (aliases), and a complexity limit without list-size caps can be bypassed; do not accept either as sufficient on its own, but do not report "no limits" when one of them exists — report the specific hole.
- Persisted queries (Apollo APQ) are a bandwidth feature, not a security control, unless the server is configured to reject unknown operations (`persistedQueries` allowlist / safelisting).
- Authorization implemented as a directive (`@auth(role: ADMIN)`) is fine only if the directive is actually implemented in the schema transformer; check that `@auth` is not just declared and ignored.

#### Severity guide
- Resolver returns another user's/tenant's data or runs a privileged mutation without owner/role check: **high** (critical for admin mutation or account takeover chain; it is the C11/C02 finding with C27 as related).
- Mutation reachable cross-site via GET/form-encoded with cookie auth: **medium–high** depending on the mutation (state change on behalf of the victim).
- No depth/cost/alias limits on a public endpoint with relational data: **medium** `missing-control` (availability); **high** if a demonstrated cheap query amplifies into unbounded DB work and the service is unauthenticated.
- Alias/batch bypass of login or OTP rate limiting: **medium–high** (credential/OTP brute force).
- Introspection or playground enabled in production: **low** `hardening` (info if the API is public by design). Hasura dev mode / console exposed with the admin secret defaults: **high**.
- Stack traces in errors: **low** (C14).

#### Fix patterns
```ts
// Apollo Server 4: no introspection in prod, depth/alias limits, masked errors
import depthLimit from 'graphql-depth-limit';
import { ApolloServer } from '@apollo/server';
const server = new ApolloServer({
  typeDefs, resolvers,
  introspection: process.env.NODE_ENV !== 'production',   // set NODE_ENV in the deployment too
  validationRules: [depthLimit(8)],
  csrfPrevention: true,
  includeStacktraceInErrorResponses: false,
  allowBatchedHttpRequests: false,
});
```
```ts
// Yoga with graphql-armor (depth, aliases, cost, tokens, directive counts, block field suggestions)
import { createYoga } from 'graphql-yoga';
import { EnvelopArmor } from '@escape.tech/graphql-armor';
const armor = new EnvelopArmor({ maxDepth: { n: 8 }, maxAliases: { n: 15 }, cost: { maxCost: 5000 }, blockFieldSuggestion: { enabled: true } });
const yoga = createYoga({ schema, plugins: [...armor.protect().plugins], maskedErrors: true, graphiql: false });
```
```ts
// Field-level authorization in a resolver map, owner-scoped (C11)
const resolvers = {
  Query: {
    order: async (_p, { id }, ctx) => {
      if (!ctx.user) throw new GraphQLError('UNAUTHENTICATED', { extensions: { code: 'UNAUTHENTICATED' } });
      const order = await ctx.db.order.findFirst({ where: { id, userId: ctx.user.id } });
      return order ?? null;                              // same result for missing and foreign ids
    },
  },
  User: { email: (u, _a, ctx) => (ctx.user?.id === u.id || ctx.user?.role === 'admin' ? u.email : null) },
};
// per-request loaders: const loaders = () => ({ users: new DataLoader(batchUsers) }) inside context(), never at module scope
```
- Hasura: set `HASURA_GRAPHQL_ENABLE_CONSOLE=false`, `HASURA_GRAPHQL_DEV_MODE=false`, `HASURA_GRAPHQL_ENABLE_INTROSPECTION`/`disabled roles` in prod, role permissions with real row filters (`{"user_id": {"_eq": "X-Hasura-User-Id"}}`), a node/depth/rate limit in the API limits, and an allow-list of operations when the clients are first-party.
- Strawberry/graphene/Ariadne: add `QueryDepthLimiter`, `MaxTokensLimiter`, disable introspection (`DisableIntrospection` extension / validation rule), use `permission_classes` on fields, set `DEBUG=False`.
- HotChocolate: `.AddMaxExecutionDepthRule(8)`, `.ModifyCostOptions`, `.DisableIntrospection(env.IsProduction())`, `[Authorize]` on types/fields and `.AddAuthorization()`.
- CSRF for cookie auth: reject non-JSON content types and GET mutations; require a custom header (`apollo-require-preflight: true`) or use bearer tokens.

---

### WebSocket, SSE and Socket.IO

#### Pass criteria
- **Authentication happens during the upgrade/handshake** on the server, using a credential the browser cannot be tricked into attaching from another site (see Origin), and the resulting principal is stored on the connection. An unauthenticated socket that "authenticates" later by sending a message is acceptable only if it can do nothing before that and is closed after a short timeout.
- **Origin is validated on the upgrade** for any connection that authenticates with cookies (or any ambient credential): the `Origin` header is compared with an exact allowlist, and missing/null Origin from a browser is rejected. Without this, a malicious page can open a socket to the victim's logged-in session (cross-site WebSocket hijacking, CSWSH). Bearer tokens passed explicitly (first message, `Sec-WebSocket-Protocol`, or short-lived ticket) are not ambient and avoid CSWSH. CORS does not apply to WebSockets.
- **Per-message authorization**: every event handler checks the principal's right to the named resource (room, channel, document, conversation id) exactly as the REST endpoint would; **room/channel join** is authorized, not just a string the client chooses (`socket.join(data.room)` is an IDOR). Sender identity in broadcast messages comes from the connection, not the payload.
- Authorization is re-evaluated or the connection is closed when the session is revoked, the password changes, or membership is removed. Long-lived sockets must not outlive logout.
- **Messages are validated** (schema, type, length) and **size-limited** (`maxPayload`/`maxHttpBufferSize`); malformed JSON does not crash the process (try/catch around `JSON.parse`, error handler on the socket).
- **Rate limits** per connection and per principal on messages and on connection count (connection flood, message flood, subscription flood). Idle/ping timeouts exist.
- SSE endpoints authenticate like any GET API and scope the event stream to the principal; they do not stream another tenant's events from a shared emitter without filtering.
- Token in query string is a hardening concern (C16: logged in URLs); prefer a short-lived single-use ticket.

#### How to check
1. Find the server: `new WebSocketServer` / `new WebSocket.Server` (ws), `socket.io` `new Server(`, `io.on('connection'`, `@WebSocketGateway`, `@SubscribeMessage`, `fastify-websocket`/`@fastify/websocket`, `uWebSockets`, `Channels`/`channels.generic.websocket.AsyncWebsocketConsumer` (Django), `FastAPI @app.websocket`, `Starlette WebSocket`, `ActionCable`, `Phoenix.Channel`, `SignalR` (`MapHub`), `EventSource`/`text/event-stream` for SSE, Supabase/Firebase realtime (policies are the control, see RLS rules in C18).
2. Authentication point: `verifyClient` (ws), `io.use((socket, next) => ...)` middleware or `handshake.auth`/`handshake.headers.cookie` (Socket.IO), `canActivate`/`WsGuard` (NestJS — guards on `@WebSocketGateway` are **not** automatically applied from HTTP global guards), `connect()` in Django Channels consumers (`self.scope['user']` anonymous accepted?), `[Authorize]` on SignalR hubs.
3. Origin check: look for `req.headers.origin` / `verifyClient` origin logic; Socket.IO `cors: { origin: '*' }` with cookie credentials; Socket.IO v4 defaults to no CORS headers but `allowRequest` is the place to check Origin for the WebSocket transport; `cors: true` is unsafe. Django Channels: `AllowedHostsOriginValidator` / `OriginValidator` wrapped around the router. SignalR: CORS config plus `WithOrigins`. Check that `Access-Control-Allow-Origin: *` on the HTTP part is not mistaken for protection on the socket.
4. Authorization: list every `socket.on('...')` / `@SubscribeMessage('...')` / consumer `receive` handler and compare with REST. Highlight handlers that use ids from the payload (`data.roomId`, `data.userId`, `data.docId`) to read or write data, `socket.join(`, `io.to(room).emit`, `broadcast`.
5. Limits: `maxPayload` (ws default 100 MiB!), `maxHttpBufferSize` (Socket.IO default 1 MB), connection limits, throttle on emit.
6. Revocation: does logout/ban/role removal call `socket.disconnect()`/`io.in(userRoom).disconnectSockets()`?
7. Subscriptions to server-side data: pub/sub channel names built from client input (`redis.subscribe(`chat:${data.channel}`)`) — cross-tenant leakage (C30).

#### False-positive traps
- Socket.IO with token auth in `handshake.auth` is not vulnerable to CSWSH, because a cross-site page cannot know the token. The cookie-plus-no-Origin-check combination is the vulnerable one.
- `ws` accepting any Origin is fine for a server that only accepts explicit tokens and never reads cookies.
- Public broadcast channels (public chat, price tickers) legitimately need no per-message authorization; the check is that private rooms are separate and that publishing is authorized.
- NestJS: gateways inherit `@UseGuards` only if applied to the gateway or handlers; app-level `APP_GUARD` HTTP guards often do not cover gateways. Read the gateway.
- Django Channels `AuthMiddlewareStack` only populates `scope['user']`; the consumer must still reject `AnonymousUser`.

#### Severity guide
- CSWSH with cookie auth that performs or reads authenticated actions: **high** (account actions or private data readable cross-site); **medium** if limited to low-sensitivity events.
- Join/subscribe to arbitrary room or document id exposing other users' data: **high** (C11 root, C27 related).
- Unauthenticated socket that can invoke privileged events: **high–critical**.
- Messages unvalidated leading to crash of the process: **medium** (availability), more if it also reaches injection sinks (C03/C04/C24).
- No message/connection rate limit: **medium** `missing-control`; no `maxPayload` override on `ws` defaults for a public endpoint: **low–medium**.
- Session revocation does not close sockets: **low–medium**.

#### Fix patterns
```js
// ws: validate Origin and authenticate during upgrade; limit payload
const ALLOWED = new Set(['https://app.example.com']);
const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });
server.on('upgrade', async (req, socket, head) => {
  const origin = req.headers.origin;
  if (!origin || !ALLOWED.has(origin)) return socket.destroy();     // blocks cross-site WebSocket hijacking
  const user = await authenticate(req);                              // session cookie or ticket, verified server-side
  if (!user) { socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n'); return socket.destroy(); }
  wss.handleUpgrade(req, socket, head, (ws) => { ws.user = user; wss.emit('connection', ws, req); });
});
```
```js
// Socket.IO: auth middleware, Origin allowlist, authorized room joins, validated payloads
const io = new Server(httpServer, {
  maxHttpBufferSize: 64 * 1024,
  cors: { origin: ['https://app.example.com'], credentials: true },
  allowRequest: (req, cb) => cb(null, ALLOWED.has(req.headers.origin)),   // also covers the WebSocket transport
});
io.use(async (socket, next) => {
  const user = await verifyToken(socket.handshake.auth?.token);
  if (!user) return next(new Error('unauthorized'));
  socket.data.user = user; next();
});
io.on('connection', (socket) => {
  socket.on('join', async (raw, ack) => {
    const { roomId } = JoinSchema.parse(raw);                         // zod
    if (!(await canAccessRoom(socket.data.user.id, roomId))) return ack?.({ error: 'forbidden' });
    socket.join(`room:${roomId}`);
  });
  socket.on('message', async (raw) => {
    const { roomId, text } = MessageSchema.parse(raw);
    if (!socket.rooms.has(`room:${roomId}`)) return;                  // membership comes from server state
    io.to(`room:${roomId}`).emit('message', { from: socket.data.user.id, text });   // sender from the connection, never the payload
  });
});
// on logout / ban: io.in(`user:${userId}`).disconnectSockets(true)
```
- Django Channels: `AllowedHostsOriginValidator(AuthMiddlewareStack(URLRouter(...)))`; in `connect()` call `self.close()` when `self.scope['user'].is_anonymous`; authorize the group name from DB membership before `group_add`.
- Rate limit per connection (token bucket in memory, or Redis for multi-instance) and close after repeated violations.

---

### gRPC, RPC and tRPC

#### Pass criteria
- Authentication is enforced by a **server interceptor / middleware that covers every method type** (unary, server-stream, client-stream, bidi) and every service registered on the server, including health, admin, and legacy/compat services. Channel identity (mTLS) is bound to an application principal by policy, not by a caller-controlled field.
- **Per-method authorization** with deny-by-default; resource ids in request messages are checked against the principal (C11), and tenant context comes from the authenticated peer, not from a request field.
- Server **reflection is disabled in production** for externally reachable services (or restricted to authenticated operators), and so are debug/admin RPCs (`grpc.reflection`, `grpc_cli`-style services, `/debug/pprof` on the same port).
- TLS (or mTLS between services) is on for non-loopback traffic: no `insecure` credentials / `grpc.credentials.createInsecure()` / `ServerCredentials.createInsecure()` / `WithInsecure()` / `grpc.insecure_channel` outside localhost and mesh-terminated TLS that is documented.
- **Limits**: max receive/send message size, per-RPC deadlines/timeouts (server enforces max deadline), max concurrent streams, keepalive and connection age, stream message count/duration for long-lived streams. Default gRPC receive limit is 4 MB in most implementations; raising it to `-1`/unlimited is a finding.
- Input validation per message (protoc-gen-validate / protovalidate / buf validate / zod for tRPC); enum zero values and missing fields do not default to privileged behaviour.
- tRPC: every procedure that is not meant to be public uses a protected procedure (`protectedProcedure`, `middleware` that throws `UNAUTHORIZED`), and inputs have `.input(zodSchema)`. The context is built per request from the session.

#### How to check
1. Find servers: `.proto` files and `grpc.Server`/`grpc.NewServer`, `@grpc/grpc-js` `new Server()`, `grpcio` `grpc.server(`, `tonic::transport::Server`, `@nestjs/microservices` `Transport.GRPC`, `ConnectRPC`/`connect-node`, Twirp, `@trpc/server` (`initTRPC`, `createTRPCRouter`, `publicProcedure`), JSON-RPC (`jsonrpc`, `"method":`), Thrift, Cap'n Proto, XML-RPC.
2. Interceptors: `grpc.UnaryInterceptor` **and** `grpc.StreamInterceptor` (Go: forgetting the stream interceptor is common), `ChainUnaryInterceptor`, Python `grpc.ServerInterceptor` (needs to handle `intercept_service` for all handler types), Java `ServerInterceptor`, NestJS `@UseGuards` on `@GrpcMethod`. Compare the list of services/methods in the `.proto` with the methods the interceptor skips (allowlists like `if method == "/pkg.Health/Check"` should be exact and short).
3. Reflection: `reflection.Register(s)` (Go), `grpc_reflection.v1alpha.enable_server_reflection` (Python), `ProtoReflectionService`/`ServerReflection` (Java), `tonic_reflection` (Rust), `grpcReflection` for Node. Gate it on environment.
4. TLS: credentials construction; mesh sidecar (Istio/Linkerd) config in IaC (needs-verification if absent).
5. tRPC: grep `publicProcedure` usages and look at each; check that `ctx.session` is non-null in the protected middleware; check that `.mutation` handlers filter by `ctx.session.user.id`; `createCallerFactory` server-side callers bypass middleware only if misused.
6. JSON-RPC over HTTP: verify method allowlist, authentication on the HTTP layer, batch size limits (batch arrays are the alias-like amplification), and that method names are not used to dispatch to arbitrary functions (`handlers[req.method]` without `hasOwn` check → prototype keys like `constructor`/`__proto__`).
7. gateway paths: grpc-gateway / Envoy gRPC-JSON transcoding expose methods over HTTP; auth must apply on the HTTP path as well.

#### False-positive traps
- Reflection enabled on an internal service in a private network with mTLS is a hardening note, not a finding.
- Plaintext gRPC between sidecar and app on localhost, with the mesh doing mTLS between pods, is normal; confirm from IaC/mesh config rather than reporting blindly.
- Auth done in a gateway/proxy in front is acceptable only if the service is not reachable except through it; mark `needs-verification` when the network layout is outside the repo.
- tRPC `publicProcedure` that only serves public data (health, public listing) is fine.

#### Severity guide
- A method (or whole stream/service) with no authentication on an externally reachable listener: **high–critical** by what it does.
- Missing resource authorization in an authenticated method: **high** (C11).
- Reflection exposed on an internet-facing service: **low–medium** (it hands the attacker the full API surface; severity grows with the unauth methods behind it).
- Insecure credentials on a non-local, non-mesh link: **medium–high** (C08).
- No max message size / deadlines on a public service: **medium** (C29).

#### Fix patterns
```go
// Go: cover unary AND streaming, deny by default, reflection only outside prod
s := grpc.NewServer(
    grpc.Creds(credentials.NewTLS(tlsCfg)),
    grpc.ChainUnaryInterceptor(authUnary, authzUnary),
    grpc.ChainStreamInterceptor(authStream, authzStream),
    grpc.MaxRecvMsgSize(1<<20),
    grpc.MaxConcurrentStreams(100),
)
if os.Getenv("ENV") != "production" { reflection.Register(s) }
```
```ts
// tRPC: protected procedure; ownership in the query
const t = initTRPC.context<Context>().create();
const isAuthed = t.middleware(({ ctx, next }) => {
  if (!ctx.session?.user) throw new TRPCError({ code: 'UNAUTHORIZED' });
  return next({ ctx: { ...ctx, user: ctx.session.user } });
});
export const protectedProcedure = t.procedure.use(isAuthed);
export const orderRouter = t.router({
  byId: protectedProcedure.input(z.object({ id: z.string().uuid() }))
    .query(({ ctx, input }) => ctx.db.order.findFirst({ where: { id: input.id, userId: ctx.user.id } })),
});
```
- Always set a client and server deadline; reject requests whose deadline is absent or exceeds the maximum.

---

### Inbound webhooks

#### Pass criteria
- Every webhook receiver **verifies the sender's signature before any side effect**, using the **raw request body bytes** (not the re-serialized parsed JSON) and the provider's scheme: Stripe `Stripe-Signature` via `stripe.webhooks.constructEvent(rawBody, sig, endpointSecret)`, GitHub `X-Hub-Signature-256` (`sha256=` HMAC of the body), Slack `X-Slack-Signature` over `v0:{timestamp}:{body}` with `X-Slack-Request-Timestamp`, Twilio `X-Twilio-Signature` via `validateRequest`/`RequestValidator` over the full URL and sorted params, Shopify `X-Shopify-Hmac-Sha256` (base64), Paddle/Lemon Squeezy/Svix (`svix` library verifies `svix-signature`), SendGrid/Mailgun/Postmark signature headers, Clerk/Supabase webhooks via Svix.
- The comparison is **constant time** (`crypto.timingSafeEqual` on equal-length buffers, `hmac.compare_digest`, `hash_equals`, `subtle.ConstantTimeCompare`), not `===`/`==`.
- A **timestamp tolerance** is enforced where the scheme includes one (Stripe default 300 s, Slack 5 minutes), and **replays are rejected** by storing processed event ids (idempotency) with a retention at least as long as the tolerance window and the provider's retry horizon.
- The signing secret is per environment, comes from configuration, and verification **fails closed**: no secret configured → reject (never `if (secret) verify()` and otherwise skip).
- The handler is **idempotent**: processing the same event twice does not double-grant, double-ship, or double-credit; event ordering is not assumed (Stripe events can arrive out of order; re-fetch the object from the provider API for authoritative state when the amount/status matters).
- The webhook body is treated as untrusted data after verification: ids are mapped to tenants by looking up server state, not by trusting fields like `metadata.userId` unless the app itself wrote them when creating the object.
- The route is excluded from CSRF/session middleware deliberately (C06) and from body-parsers that consume or alter the raw body, but is still rate-limited or at least cheap to reject.
- Webhook endpoints do not echo secrets or full error detail to the caller.

#### How to check
1. Find receivers: routes containing `webhook`, `/hooks/`, `/callback`, `/stripe`, `/github`, `/slack/events`, `/twilio`, `/sns`, `/paypal`; provider SDK calls `constructEvent`, `Webhook(`/`webhooks.verify`, `verifyRequestSignature`, `validateRequest`, `validate_request`.
2. For each receiver, answer five questions: (a) is there a signature check, (b) is it over the raw body, (c) constant time, (d) timestamp/replay, (e) fail-closed on missing secret/header.
3. Raw body handling: Express `express.raw({ type: 'application/json' })` **before** `express.json()` for that route; Next.js App Router `await req.text()`; Next.js Pages `bodyParser: false`; Fastify `addContentTypeParser`/`rawBody` plugin; NestJS `rawBody: true` in `NestFactory.create`; Django `request.body` (read before `request.POST`/DRF parsing); Flask `request.get_data()`; Laravel `$request->getContent()`. Verifying `JSON.stringify(req.body)` is a bug: it works in tests and breaks (or is forgeable through canonicalization differences) in production.
4. Compare: `signature === expected`, `==`, `.equals(` on strings; `if (!secret) return next()`; `skipVerification`, `NODE_ENV !== 'production'` guards that skip checks (a dev bypass that ships).
5. Idempotency: processed-event table / unique constraint on `event.id`; check that the id is recorded **atomically with the effect** (in the same transaction) not before (lost events on crash) or after with no unique constraint (duplicates).
6. Unsigned webhook providers (some SMS delivery receipts, legacy callbacks): look for IP allowlist, shared secret in URL path, or mTLS; a secret in a URL is acceptable-but-weak and gets logged (C16) — rate low.
7. AWS SNS HTTP(S) endpoints must verify the SNS message signature and the `SigningCertURL` host (`sns.<region>.amazonaws.com`) and handle `SubscriptionConfirmation` only for the expected TopicArn; `SubscribeURL` must not be fetched blindly (SSRF, C23).

#### False-positive traps
- `express.json({ verify: (req, res, buf) => { req.rawBody = buf } })` is a correct way to keep the raw bytes while parsing.
- Stripe's `constructEvent` already does constant-time compare and tolerance; do not require extra code around it. Same for Svix/Octokit `webhooks` verify helpers.
- Webhook handlers that only **trigger a refetch** of data by id from the provider API (and ignore the body) are far less sensitive; signature absence is then `missing-control`, not high impact, unless the refetch has side effects or can be flooded.
- Body-less pings (Slack URL verification `challenge`) legitimately return early, but only after the signature check passes for event callbacks.
- Local test webhooks that the code gates by an explicit env var that defaults to *off* are fine.

#### Severity guide
- No signature verification on a webhook that changes money, entitlements, accounts, or user data (payment succeeded, subscription active, role grant, deployment trigger): **high–critical** (forged event = free product/privilege). Confirm by tracing the effect.
- Verification over parsed/re-serialized body or non-constant-time comparison only: **low–medium** hardening (compare timing is rarely practically exploitable; the re-serialization bug is a reliability and bypass risk — rate medium if exploitable canonicalization differences exist).
- No replay protection/idempotency on money-moving effects: **medium–high** (double credit on retries is an ordinary-operation bug as well as an attacker replay).
- Fail-open when secret is unset: **high** if production can plausibly lack it (the example `.env` leaves it empty), else medium.
- Unsigned callbacks with side effects and no other authentication: as the first row.

#### Fix patterns
```js
// Express: Stripe with raw body, signature verified before effects, idempotent
app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), async (req, res) => {
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.STRIPE_WEBHOOK_SECRET); // throws on bad sig/old timestamp
  } catch { return res.sendStatus(400); }
  const inserted = await db.processedEvent.createMany({ data: [{ id: event.id }], skipDuplicates: true });
  if (inserted.count === 0) return res.sendStatus(200);          // replay/duplicate
  await handleEvent(event);                                       // effect and the processedEvent insert ideally in one transaction
  res.sendStatus(200);
});
```
```js
// Generic HMAC (GitHub-style): raw body, constant time, equal-length check
import crypto from 'node:crypto';
function verify(rawBody, header, secret) {
  if (!secret || !header?.startsWith('sha256=')) return false;
  const expected = Buffer.from('sha256=' + crypto.createHmac('sha256', secret).update(rawBody).digest('hex'));
  const got = Buffer.from(header);
  return got.length === expected.length && crypto.timingSafeEqual(got, expected);
}
// Slack: also reject if |now - X-Slack-Request-Timestamp| > 300 s and sign `v0:${ts}:${rawBody}`
```
```python
# Python / FastAPI
body = await request.body()
mac = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
if not hmac.compare_digest(f"sha256={mac}", request.headers.get("x-hub-signature-256", "")):
    raise HTTPException(status_code=401)
```
- Twilio: `RequestValidator(authToken).validate(fullUrl, params, signature)`; the URL must match what Twilio called (watch proxies rewriting scheme/host; use the public URL from config).
- Record `event.id` in a table with a unique index and TTL cleanup; when the effect is non-transactional (email), make it conditional on the dedupe insert succeeding.

---

### Message queues and background consumers

Covers RabbitMQ/AMQP, Kafka, SQS/SNS, Pub/Sub, NATS, Redis streams/lists/pub-sub, BullMQ/Bull/Agenda/Sidekiq/Celery/RQ/Hangfire, cron/worker processes.

#### Pass criteria
- **Message contents are untrusted input** unless the producer is authenticated and authorized for that message type. A worker validates schema and re-derives authority: the job's `userId`/`tenantId` is used as a *scope for queries*, and any permission-relevant decision uses current server state (the user may have been removed or demoted since enqueue). Privileged message types (`admin.*`, `migrate`, `replay`) are not accepted from channels that lower-trust producers can publish to.
- **Tenant context travels with the job** and is applied on every query the worker makes (C30). Workers that run with a superuser DB role and no tenant filter are a cross-tenant risk if the payload is attacker-influenced.
- **Broker access control**: authentication on (no anonymous guest RabbitMQ user, Redis `requirepass`/ACL, Kafka SASL/TLS, NATS auth, SQS/SNS IAM scoped to named queues/topics), TLS in transit, per-service credentials with least privilege (publish vs consume, per-topic ACLs), management UI not exposed. Default credentials (`guest/guest`, empty Redis password, `amqp://` on a public host) are findings (also C12/C32).
- **Safe deserialization**: messages are JSON/Protobuf/Avro with schema; never `pickle`, Java native serialization, `marshal`, YAML `load`, `node-serialize`, `.NET BinaryFormatter`. Celery: `accept_content=['json']`, `task_serializer='json'` (the pickle serializer on a broker that others can write to is remote code execution — C24). Sidekiq/Resque/ActiveJob use JSON arguments; `Marshal.load`/`YAML.load` of job payloads is a finding.
- **Poison messages cannot wedge or crash the consumer**: bounded retries with backoff, a dead-letter queue, no infinite requeue loop (`nack(requeue=true)` on every error), parse errors acknowledged to DLQ. DLQs and error logs do not become an unprotected store of sensitive payloads (redaction, ACL, retention).
- **Idempotent consumers**: at-least-once delivery means duplicates; side effects have an idempotency key (C22). Ack happens after the durable effect, not before.
- Consumers enforce **size limits** and concurrency limits; per-tenant/ per-user enqueue quotas exist where users can trigger jobs (a user-triggerable export/email job without a quota is a cost/DoS vector, C29/C10).
- Producers do not put secrets (tokens, passwords) in payloads that sit in the broker or DLQ.
- Job-trigger endpoints (admin "run job now", "replay failed jobs", BullBoard/Sidekiq Web/Flower/Celery monitoring UIs) require authentication and authorization (C02).

#### How to check
1. Find consumers/producers: `amqplib`/`pika`/`@RabbitSubscribe`, `kafkajs`/`confluent_kafka`/`@KafkaListener`/`sarama`, `@aws-sdk/client-sqs` `ReceiveMessage`/`sqs-consumer`, `@google-cloud/pubsub`, `nats`, `bullmq` `new Worker`, `Bull`/`bee-queue`/`agenda`, `celery`/`@shared_task`/`@app.task`, `rq`, `sidekiq`/`perform_async`, `Hangfire`, `Rabbit` configs in `docker-compose`.
2. For each consumer read the handler from first line: how it parses, validates, and which fields it uses to select data or perform actions; whether `tenantId`/`userId` from the payload is checked against the entity it touches (e.g. `await db.order.update({ where: { id: job.data.orderId } })` — no tenant/user scoping, and the producer is a REST endpoint that passes through a client-supplied orderId).
3. Check how the enqueue path validated inputs: payloads built from request bodies without validation make queue workers a **second-order injection sink** (SQL/shell/URL fetch in the worker: C04/C23/C24).
4. Serialization settings: Celery config (`CELERY_ACCEPT_CONTENT`, `task_serializer`, `result_serializer`), Python `pickle.loads(` near consumers, Java `ObjectInputStream`, Ruby `Marshal.load`, `YAML.load`, PHP `unserialize(` on queue payloads (Laravel queue payloads are signed only with `APP_KEY`; a leaked `APP_KEY` with a writable Redis becomes RCE).
5. Broker config: `docker-compose.yml`, Helm, Terraform: default users, `0.0.0.0` bindings, no auth, ports published, `RABBITMQ_DEFAULT_USER` literals; SQS queue policies with `Principal: "*"`; SNS topics with wildcard publish; Pub/Sub IAM `allUsers`. Mark deployment-only facts `needs-verification`.
6. Retry/DLQ: `maxRetries`, `attempts`, `backoff`, `deadLetterTargetArn`, `x-dead-letter-exchange`, `requeue`. Look for catch-all that `nack`s with requeue (poison loop) or swallows errors and acks (lost message).
7. Multi-tenant: queue names or topic names containing tenant ids built from untrusted input; shared consumers that cache per-tenant context in module globals.

#### False-positive traps
- A worker that trusts its queue is acceptable **when** only the application's own trusted components can publish (broker auth + ACL verified) and the enqueue side validated and authorized the payload. State both facts in the evidence. If broker ACLs are outside the repo, the status is `needs-verification`, not `fail`.
- Passing an entity id in the job and re-loading the entity in the worker (with tenant-scoped query) is the recommended pattern; do not flag the id itself.
- Redis used purely as a cache or rate limiter is not a queue surface; BullMQ jobs stored in Redis are.
- Celery `pickle` with a broker bound to localhost and no untrusted writers: report as `hardening` (low), as exposure depends on deployment.

#### Severity guide
- Untrusted-writable broker plus unsafe deserializer (pickle/Marshal/native Java): **critical** (RCE).
- Broker with default/no credentials reachable beyond localhost (in-repo compose publishes the port to `0.0.0.0`): **high**; **medium** if only dev compose and prod is outside the repo (mark needs-verification).
- Worker performs privileged action based on payload-supplied principal with no re-check, where the payload originates from user input: **high** (C11/C02 root).
- Cross-tenant worker (missing tenant scoping) where tenant id from payload is attacker-influenced: **high**.
- Poison-message loop or unbounded retry that can be triggered by a user: **medium** (availability).
- Missing idempotency on money/entitlement jobs: **medium–high** by impact (C22).
- Unauthenticated queue dashboard (Bull Board, Flower, Sidekiq Web, Hangfire dashboard): **high** (view/replay/delete jobs, payloads with PII); Hangfire's default allows local requests only.

#### Fix patterns
```ts
// BullMQ worker: schema validation, re-authorization from server state, tenant-scoped query, bounded retries
const JobSchema = z.object({ orderId: z.string().uuid(), tenantId: z.string().uuid() }).strict();
new Worker('export', async (job) => {
  const { orderId, tenantId } = JobSchema.parse(job.data);              // invalid → fails permanently (UnrecoverableError), goes to failed/DLQ
  const order = await db.order.findFirst({ where: { id: orderId, tenantId } });
  if (!order) throw new UnrecoverableError('not found');
  await doExport(order);
}, { connection, concurrency: 5, limiter: { max: 20, duration: 1000 } });
// enqueue with attempts: 5, backoff: { type: 'exponential', delay: 2000 }, removeOnComplete/removeOnFail with age
```
```python
# Celery: JSON only
app.conf.update(task_serializer='json', accept_content=['json'], result_serializer='json',
                broker_use_ssl={'ssl_cert_reqs': ssl.CERT_REQUIRED}, task_acks_late=True)
```
- Create broker credentials per service with permissions limited to the queues/topics it needs; enable TLS; bind to private networks; remove the default `guest` user.
- SQS/SNS: restrict queue policy principals to the producing role/service ARN and `aws:SourceArn`.
- Add an idempotency key (`jobId` derived from the business operation) and a unique constraint on the effect.
- Wrap dashboards behind the app's admin authentication or an internal network.

---

### Custom TCP/UDP protocols and framing

#### Pass criteria
- A connection must **authenticate before any state change or data read**: a handshake with a shared secret/token (HMAC challenge-response, not a static plaintext password), mTLS, or a signed token; the server does not trust source IP, hostnames sent by the client, or a version byte as identity. Encryption for anything beyond loopback (TLS; not home-grown XOR/ECB).
- **Frames are length-checked against a maximum before allocation** (`Buffer.alloc(len)`, `make([]byte, n)`, `new byte[len]`, `vec![0; len]`): the length field is unsigned/validated, bounded per message type, and total buffered bytes per connection are capped, so a 4 GiB length prefix cannot exhaust memory. Integer overflow/underflow on `len + header` is considered; negative lengths (signed types) are rejected.
- **Timeouts**: read/idle/handshake deadlines, maximum connections and per-IP limits (slowloris-style stalling), partial-frame buffers freed on disconnect.
- Parsing is **strict and total**: unknown message types, truncated frames, trailing garbage, duplicate fields and invalid UTF-8 are rejected without crashing; a parse failure closes the connection rather than desynchronizing the stream (request smuggling in a custom protocol).
- **Replay and reflection** (esp. UDP): messages carry nonce/sequence/timestamp bound to the session; UDP services that respond to unauthenticated packets do not amplify (response size ≤ request size until the peer is verified, e.g. cookie/handshake), and sender addresses are not trusted for authorization.
- Message types that mutate state are authorized per type; admin/debug commands are not reachable by unauthenticated peers; the listener binds to the intended interface (`127.0.0.1` vs `0.0.0.0`).
- Memory-unsafe parsers (C/C++/unsafe Rust) are covered by C36.

#### How to check
1. Find listeners: `net.createServer`, `net.Server`, `dgram.createSocket`, `socket.bind`/`listen`, `asyncio.start_server`, `socketserver.TCPServer`/`UDPServer`, `tokio::net::TcpListener`, `net.Listen("tcp"`, `ServerSocket`, `TcpListener`/`UdpClient` (C#), `libuv`, `epoll`; protocol libraries (`protobufjs`, `msgpack`, `cbor`, `struct.unpack`, `readUInt32BE`, `binary.BigEndian`).
2. Find the frame reader: how it determines the length, where it enforces maximums, what it does on short reads; search `readUInt32BE(0)` followed by allocation; look for loops that accumulate `Buffer.concat` without a cap.
3. Find the first message handler and confirm authentication precedes dispatch; check whether the "auth" is a constant string in code (C12) or a check that can be skipped by sending a different command id first.
4. Check bind address and exposure: `listen(port)` with no host binds all interfaces in Node; Docker `ports:` publishing.
5. UDP: look for echo/response behaviours with no source validation.
6. Compare to a spec (README/protocol doc) when present; deviations in length/limits between doc and code are findings candidates.

#### False-positive traps
- Loopback-only listeners used for local IPC (C35 covers the local-attacker model: other users/processes on the host, browsers via DNS rebinding) — rate by who can reach the port.
- Length fields already bounded by a framing library (`LengthFieldBasedFrameDecoder(maxFrameLength,...)` in Netty, `grpc` limits, `websockets` `max_size`) are fine.
- A handshake using a shared secret loaded from configuration over TLS is acceptable for service-to-service, though rotation and per-peer secrets are better.

#### Severity guide
- Unauthenticated peer can invoke state-changing/admin commands: **high–critical**.
- Attacker-controlled length used to allocate before bound check on an internet-reachable port: **high** (process crash / memory exhaustion; remote crash of the whole service); **medium** when reachable only from authenticated peers.
- No timeouts/connection caps on a public listener: **medium** `missing-control`.
- Amplifying UDP responder reachable from the internet: **medium–high** (reflects abuse to third parties).
- Plaintext protocol with credentials over untrusted networks: **medium–high** (C08).

#### Fix patterns
```js
// Node: bounded length-prefixed framing with auth before dispatch and timeouts
const MAX_FRAME = 1 << 20;
net.createServer((sock) => {
  sock.setTimeout(30_000, () => sock.destroy());
  let buf = Buffer.alloc(0), authed = false;
  sock.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (buf.length > MAX_FRAME + 4) return sock.destroy();                 // cap buffered bytes
    while (buf.length >= 4) {
      const len = buf.readUInt32BE(0);
      if (len === 0 || len > MAX_FRAME) return sock.destroy();             // reject before allocating
      if (buf.length < 4 + len) break;
      const frame = buf.subarray(4, 4 + len); buf = buf.subarray(4 + len);
      if (!authed) { if (!verifyHello(frame)) return sock.destroy(); authed = true; continue; }
      handle(frame);
    }
  });
}).listen(PORT, '127.0.0.1');
```
- Use an established framing/serialization layer (gRPC, Protobuf with enforced max, TLS) rather than extending a bespoke one; use challenge-response with HMAC and a per-connection nonce for authentication; bind addresses explicitly; reject unknown message types and close on first protocol violation.

---

### Reporting notes for C27
- A finding on one of these surfaces normally has the **root control elsewhere** (C02/C11 for missing resolver/handler authorization, C06 for GraphQL CSRF, C24 for deserialization, C29 for resource limits, C12 for broker credentials). Use C27 as the primary control when the defect is specific to the surface (CSWSH, webhook signature, GraphQL alias bypass, queue ACL, framing), and list the others in `related_controls`.
- Status `needs-verification` is right when the deciding fact is a broker ACL, a mesh policy, a gateway auth, or a provider-side setting that the repository does not show. Add the exact check to `needs_verification` (for example "confirm the SQS queue policy only allows the worker role to `ReceiveMessage` and the API role to `SendMessage`").
- Do not run load against any live surface. Prove depth/alias/frame-length problems by reading the validation code and, if a sandbox exists, with a unit test against the local server instance.
