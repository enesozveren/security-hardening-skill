# Business logic controls

C22 Business logic, workflow integrity & race conditions · C37 Application-specific risks

Scanners cannot find these: every request is well-formed and authorized, yet the application does something its owner never intended — spends one balance twice, redeems one coupon forty times, skips the payment step, buys at a price the client chose. They need a reading of what the code *assumes* ("this runs once", "the client sent the real price", "step 3 happens after step 2") and a check that the server enforces that assumption. Rate by the money, data or access the broken rule protects.

## Contents
- [C22 Business logic, workflow integrity & race conditions](#c22-business-logic-workflow-integrity--race-conditions)
- [C37 Application-specific risks](#c37-application-specific-risks)

---

## C22 Business logic, workflow integrity & race conditions

### Pass criteria
- **Single-use and limited resources are consumed atomically.** Coupons, vouchers, gift cards, invite/signup tokens, password-reset tokens, one-time download links, "first N users" promotions, stock, seats, wallet/credit balances, rate and quota counters, and refresh tokens are decremented or marked used by a single statement or lock that cannot interleave with a second request: conditional `UPDATE ... WHERE balance >= :amt AND used_at IS NULL` (checking the affected-row count), a unique constraint on the redemption row, `SELECT ... FOR UPDATE` inside a transaction, an atomic increment/decrement, or optimistic locking with a version column and retry.
- **No read-modify-write across separate statements.** Code that reads a value, decides in application memory, then writes it back (`if (user.balance >= price) { user.balance -= price; save() }`) is a finding unless inside a transaction with a row lock or at SERIALIZABLE isolation with retry. Two parallel requests both pass the check.
- **Idempotency.** Payment creation, order placement, transfers, refunds, payout and any "create something that costs money" endpoint accept an `Idempotency-Key` (or derive one) and persist it with a unique constraint, returning the stored result on replay. Inbound webhooks (Stripe, PayPal, GitHub, Shopify…) record the provider's event ID in a unique table before applying effects, so retries and attacker replays are harmless.
- **Server-side authority over price, amount, quantity and currency.** The server loads the price from its own catalog/DB for each line item, computes totals, tax, shipping and discounts itself, and charges that amount. Client-supplied `price`, `total`, `amount`, `discount`, `currency`, `plan_id` → price mapping, `isPaid`, `status` or `role` fields are ignored or validated against server data.
- **Quantity and amount bounds.** Quantities are integers ≥ 1 and ≤ a sensible maximum; amounts are > 0; transfers to oneself, negative values, `NaN`/`Infinity`, strings that coerce, floats used for currency, and values near integer overflow are rejected. Money is stored as integer minor units or `Decimal`, rounded once with a defined rule (banker's vs half-up) and totals recomputed from lines, not summed from rounded parts that can be exploited by splitting.
- **Workflow state is enforced server-side.** Each transition checks the current state and the actor: an order cannot become `shipped` without `paid`; an approval cannot be self-approved or approved twice; email/phone verification cannot be bypassed by calling the next step directly; multi-step wizards (KYC, checkout, onboarding) carry state on the server, not in hidden fields or a client-writable cookie/JWT claim. A state machine table or `canTransition(from, to)` function exists, and every writer of the status column goes through it.
- **Limits and entitlements are enforced in the API, not just the UI.** Plan limits (projects, seats, API calls, storage), feature flags, trial expiry, quota per tenant, "max 3 free items" are checked server-side at creation time, in the same atomic operation as the write, and for every path that creates the resource (bulk import, API, GraphQL, background job).
- **Trial and promotion abuse is bounded.** Free trials, signup credits and referral bonuses are keyed to something costly to recreate (verified payment method, verified phone, device/identity signal), with a uniqueness constraint; referral credit cannot be earned by self-referral and is granted only after a qualifying event; rewards are reversed on refund/chargeback.
- **Replay and ordering.** Signed requests, one-time links and callbacks carry a nonce/timestamp and are rejected when old or reused. Out-of-order events (a `payment.failed` arriving after `payment.succeeded`) cannot move an object backwards.
- **Time of check = time of use for authorization-affecting values too.** The role/permission/tenant/price used to authorize the action is the one read inside the same transaction that performs it, not a value fetched earlier and reused across an `await`.
- **Cross-feature consistency.** Refund ≤ amount paid minus prior refunds; a deleted/ cancelled/ suspended object cannot still be acted on through a secondary endpoint; gift-card purchase with gift-card balance cannot loop to create value.

### How to check
1. **Inventory the "scarce things":** grep the schema and models for `balance`, `credits`, `points`, `stock`, `inventory`, `quantity`, `seats`, `remaining`, `uses`, `used`, `redeemed`, `coupon`, `voucher`, `promo`, `gift`, `invite`, `token`, `limit`, `quota`, `counter`, `attempts`. Each is a place where a count must hold under concurrency.
2. **Find the write path of each, and read it for check-then-act.** Signals of a *safe* path: `$transaction`, `prisma.$queryRaw` with `FOR UPDATE`, `.increment(`/`.decrement(`, `update({ where: { id, balance: { gte: amt } } })`, `select_for_update()`, `F('field') - n`, `UPDATE ... SET x = x - ? WHERE ... AND x >= ?`, `lockForUpdate()`, `@Version`, `lock_version`, `with_lock`, `SERIALIZABLE`, unique indexes, `INSERT ... ON CONFLICT DO NOTHING` with a rowcount check, Redis `SET NX`, `DECR` with a floor check or a Lua script. Signals of an *unsafe* path: a `findUnique`/`SELECT`/`.get()` followed later by `save()`/`update()` with a computed value, `if (x) {await y}` gaps with `await` between check and write, counters stored in a cache and written back, application-level in-memory locks/mutexes (do not work across instances or serverless).
3. **Money paths:** read checkout/payment/transfer/refund end to end. Where does the amount sent to Stripe/PayPal come from (`amount: req.body.amount`, `price: item.price` from the client cart)? Is the Stripe PaymentIntent amount computed on the server? Is the webhook event ID stored and unique? Is `Idempotency-Key` forwarded to the provider and stored locally?
4. **State machines:** find the status columns (`status`, `state`, `step`, `stage`, `verified`, `approved`, `paid`, `fulfilled`). List every place that writes them (`grep -n "status ="`/`.update({ status`) and what each checks first. Mass-assignment into those columns is also C02; a generic `PATCH /orders/:id` accepting `status` is a workflow bypass.
5. **Client-trusted values:** search request-handling code for `req.body.price`, `body.total`, `body.amount`, `discount`, `coupon_value`, `currency`, `req.body.plan`, `quantity`, `isAdmin`, `credit`, `paid`. Check GraphQL mutation inputs and server actions the same way. Check hidden form fields and cookies re-read as authoritative.
6. **Bounds:** look at validation schemas for quantity/amount (`z.number().int().positive().max(...)`, `Min`, `Positive`, `MinValueValidator`, `numeric:min`). `Number(req.body.qty)`, `parseFloat`, `parseInt` without range checks, `-1` quantities that credit the user, `0.1+0.2`-style float sums on money, and `Decimal` constructed from floats are signals.
7. **Limits in UI only:** compare front-end checks (disabled buttons, `if (projects.length >= 3)`) with the API handler; if the handler lacks the same check, the limit is cosmetic. Look at the invite, import, duplicate and "create via API key" paths specifically.
8. **Replay and webhooks:** for each inbound webhook, find where the event ID or timestamp is checked. Signature verification without replay/dedup means a captured valid request can be re-sent (C27 covers signature details).
9. **Retries and queues:** background jobs, cron, and queue consumers that can run twice (at-least-once delivery) must be idempotent; look for jobs that send money/email/credits with no dedup key.
10. **Prove it locally (never against deployed systems):** write a concurrent test that fires N parallel calls at the suspect function or a locally started instance and asserts the invariant. Run it only inside the sandbox (see `references/SANDBOX.md`: Docker with `--network none`, throwaway database container or SQLite/in-memory) and record the command in `run.checks_before`. Without a sandbox, do not run it unsandboxed without consent: report the finding from source with `confidence: likely` and describe the test that would confirm it. A minimal harness:

```js
// race.test.mjs — node --test; DB is a disposable local instance, never a real one
import { test } from 'node:test'; import assert from 'node:assert/strict';
import { redeemCoupon, resetFixture, countRedemptions } from '../src/coupons.js';
test('single-use coupon cannot be redeemed twice concurrently', async () => {
  await resetFixture({ couponId: 'C1', maxUses: 1 });
  const results = await Promise.allSettled(Array.from({ length: 20 }, () => redeemCoupon('C1', 'user-1')));
  assert.equal(await countRedemptions('C1'), 1, 'coupon redeemed more than once');
});
```
```python
# pytest + threads against a local test database (Django: TransactionTestCase, not TestCase — rollback-wrapped TestCase hides races)
from concurrent.futures import ThreadPoolExecutor
def test_wallet_not_overdrawn(db_transactional):
    w = Wallet.objects.create(balance=100)
    with ThreadPoolExecutor(20) as ex:
        list(ex.map(lambda _: try_spend(w.id, 100), range(20)))
    w.refresh_from_db(); assert w.balance >= 0 and Spend.objects.filter(wallet=w).count() == 1
```
Interpreting results: a single run passing proves little for a race; run 20–200 parallel attempts, several rounds, with SQLite replaced by the production engine where possible (SQLite's global write lock hides many races that Postgres/MySQL exhibit at READ COMMITTED). A failing run is `confirmed` evidence; a passing run on a different engine is not a pass.

### False-positive traps
- A transaction alone is **not** a lock. In Postgres/MySQL default isolation (READ COMMITTED / REPEATABLE READ), two transactions can both read `balance = 100` and both write; a plain `$transaction([findUnique, update])` or Django `atomic()` around check-then-write is still racy without `select_for_update`, an atomic expression, a conditional update or a unique constraint. Report it, but equally do not report a read inside a transaction that already uses `FOR UPDATE`/atomic update.
- An atomic update that checks the affected row count (`updateMany({where:{id, stock:{gt:0}}, data:{stock:{decrement:1}}})` with `count === 1`) **is** safe even without an explicit transaction. Do not demand a lock on top.
- Single-user, single-process tools (CLI, desktop app) with no concurrent requests: a race there is not exploitable by an attacker. Likewise state only the user themselves can affect (their own draft) and gains them nothing.
- Cosmetic or non-scarce counters (view counts, "likes" with no reward) racing is a correctness nit, not a finding.
- Unique constraints make duplicate-creation races safe; check the constraint exists in the **schema/migration**, not just in a model validation (`validates :code, uniqueness: true` in Rails and `unique=True` absent from DB, or Django `full_clean` uniqueness checks, are racy until a DB index backs them).
- Client-supplied price accepted for a donation / pay-what-you-want / marketplace seller-set price is by design; the finding is accepting a price for a *catalog* item the server owns.
- Idempotency is unnecessary for naturally idempotent writes (`PUT` of a full resource, `INSERT ... ON CONFLICT DO NOTHING`).
- Payment providers dedupe their own `Idempotency-Key`; the local gap is still the order/ledger row you create.
- Optimistic locking that throws on conflict is a correct defence; the missing piece is only a retry or a user-visible error.

### Severity guide
- Double-spend of money/credit/stock-with-cost, reusable payment or gift card, price/total accepted from the client for a real charge, refund exceeding payment: **high** (critical when exploitation is unauthenticated or by any new account and uncapped, or yields cash-out such as repeatable payouts/withdrawals).
- Coupon/voucher/invite/one-time token reuse with limited monetary value: **medium** (high when the discount can reach 100% or credits are cashable).
- Workflow step skipping that bypasses payment, KYC/verification or approval: **high**; bypassing a soft step (profile completion, email-verification used only for marketing): **low**.
- Limits enforced only in the UI (plan/seat/quota) on a paid product: **medium**; on a free tier with no cost implication: **low**.
- Negative/overflow quantity or amount that inverts a ledger: **high** if it credits the attacker, otherwise **medium**.
- Rate/attempt counters racy so a brute-force cap can be exceeded by a factor: **low–medium** (link to C10; severity follows the protected secret).
- Missing idempotency on payment/webhook handlers (duplicate charges or double fulfilment on retry): **medium** `missing-control` (high if replay by an attacker yields value).
- Trial/promotion abuse (unlimited free trials): **low–medium** `missing-control`; mark as an owner decision.
- Racy values with no demonstrable gain: **info**/`hardening`.
Kinds: exploitable race, price tampering and step skipping with a concrete request sequence are `vulnerability`; absent idempotency, absent uniqueness constraints, absent state machine are `missing-control`; replacing floats with decimals, adding a version column to a non-critical table are `hardening`. State in `impact` what an attacker gains in the product's own terms ("redeem a 100-credit voucher ~N times per second") and cap claims at what the code allows.

### Unsafe vs. safe — the details that matter
**Check-then-act (the universal pattern)**
```js
// UNSAFE: Prisma. Two parallel requests both read stock = 1.
const item = await prisma.item.findUnique({ where: { id } });
if (item.stock < qty) throw new Error('sold out');
await prisma.item.update({ where: { id }, data: { stock: item.stock - qty } });   // lost update, oversell

// SAFE: one conditional statement, check the affected count
const { count } = await prisma.item.updateMany({
  where: { id, stock: { gte: qty } }, data: { stock: { decrement: qty } },
});
if (count !== 1) throw new Error('sold out');
```
**Validate-then-write across `await`**: `const ok = await canRedeem(user, code); await markRedeemed(code)` — any `await` between check and write is a window. Merge them into one statement, or lock.

**Idempotency (payment/webhook)**
```js
// webhook: unique constraint on event_id decides the winner; later copies do nothing
try { await db.processedEvent.create({ data: { id: event.id } }); }
catch (e) { if (isUniqueViolation(e)) return res.sendStatus(200); throw e; }
await applyEvent(event);   // ideally in the same transaction as the insert
```
Insert the dedup row and the side effect **in the same transaction**; inserting first and crashing before the effect means the retry is skipped and the order is never fulfilled. For HTTP APIs: `Idempotency-Key` header → unique `(user_id, key)` row storing request hash and response; a repeat with the same key and a different body is an error, not a replay.

**Client-trusted price**
```js
// UNSAFE
const intent = await stripe.paymentIntents.create({ amount: req.body.total, currency: req.body.currency });
// SAFE: recompute from the DB, ignore client money fields
const items = await db.product.findMany({ where: { id: { in: ids } } });
const total = lines.reduce((s, l) => s + priceById[l.productId] * clampQty(l.qty), 0);   // integer cents
```
Same for coupons: look up `discount` by code on the server, check scope (product/user/min spend/expiry/max uses), apply once per order, and bound the result (`total = Math.max(total - discount, 0)`; do not let stacked codes exceed 100%).

**Workflow state**
```js
const ALLOWED = { draft: ['submitted'], submitted: ['approved','rejected'], approved: ['paid'], paid: ['shipped'] };
// transition inside the same conditional update, so two concurrent approvals cannot both succeed
const { count } = await prisma.order.updateMany({ where: { id, status: from }, data: { status: to } });
```
Also enforce *who*: the approver is not the requester; the approval threshold fits the actor's role.

**Numbers:** reject `qty <= 0`, non-integers, `qty > MAX`; `Number.isSafeInteger`; store cents as `BIGINT`; in JS never `0.1 * 3` style money math; Java `BigDecimal` with an explicit `RoundingMode` (not `new BigDecimal(double)`); Python `Decimal(str(x))` or ints; PHP `bcmath`/`brick/money`. A refund of -5 or a transfer of -50 moving money in reverse, and `qty` 2^31 wrapping in a 32-bit DB column, are classic.

**TOCTOU on files/resources:** check-then-use of a path or permission (`fs.existsSync` then `writeFile`; `os.access` then `open`) is a filesystem race — see C25. A cached authorization decision reused after the underlying role changed is a C21 session-state issue.

### Fix patterns by ORM / stack
Choose in this order: (1) a single atomic statement; (2) a unique constraint plus handling the violation; (3) a row lock inside a transaction; (4) optimistic locking with retry; (5) SERIALIZABLE with retry. Application-level mutexes and in-process maps do not work across instances.

- **Prisma:** `updateMany({ where: { id, balance: { gte: amt } }, data: { balance: { decrement: amt } } })` and check `count`; `prisma.$transaction(async tx => ...)` with `tx.$queryRaw` running `SELECT ... FOR UPDATE` when you need several statements; unique redemption: `@@unique([couponId, userId])`; optimistic: a `version Int @default(0)` column, `update({ where: { id, version }, data: { ..., version: { increment: 1 } } })` and retry on `P2025`; `$transaction(..., { isolationLevel: 'Serializable' })` with retry on `P2034`.
- **Sequelize / TypeORM / knex:** Sequelize `Model.increment('stock', { by: -qty, where: { id, stock: { [Op.gte]: qty } } })` or `sequelize.transaction(async t => Model.findByPk(id, { lock: t.LOCK.UPDATE, transaction: t }))`; TypeORM `createQueryBuilder().update().set({ stock: () => 'stock - :q' }).where('id = :id AND stock >= :q')`, `manager.findOne(E, { where, lock: { mode: 'pessimistic_write' } })` within `transaction`, `@VersionColumn()` for optimistic checks (throws `OptimisticLockVersionMismatchError`); knex `trx('items').where({ id }).forUpdate().first()` or `trx('items').where('id', id).andWhere('stock', '>=', q).decrement('stock', q)` (returns affected rows).
- **Django ORM:** `with transaction.atomic(): w = Wallet.objects.select_for_update().get(pk=pk)`; or `Wallet.objects.filter(pk=pk, balance__gte=amt).update(balance=F('balance') - amt)` and check the returned count; `UniqueConstraint` on `(coupon, user)` and catch `IntegrityError`; `get_or_create` is only safe with a DB unique constraint; `ATOMIC_REQUESTS` alone does not lock.
- **SQLAlchemy:** `session.execute(select(Wallet).where(Wallet.id == i).with_for_update()).scalar_one()`; or `update(Wallet).where(Wallet.id == i, Wallet.balance >= a).values(balance=Wallet.balance - a)` and check `result.rowcount`; `version_id_col` mapper argument for optimistic locking (raises `StaleDataError`); `UniqueConstraint` plus catching `IntegrityError`.
- **Eloquent (Laravel):** `DB::transaction(fn () => Wallet::lockForUpdate()->findOrFail($id) ...)`; `Wallet::where('id', $id)->where('balance', '>=', $amt)->decrement('balance', $amt)` (returns affected rows); `$table->unique(['coupon_id','user_id'])`; `Cache::lock('key', 10)->block(5)` for cross-request locks on non-DB resources (needs a shared cache driver such as Redis; `file`/`array` drivers do not protect multi-server setups).
- **ActiveRecord (Rails):** `Wallet.transaction { w = Wallet.lock.find(id) ... }` (`with_lock` is shorthand), `Wallet.where(id: id).where('balance >= ?', amt).update_all(['balance = balance - ?', amt])` and check the count, `lock_version` integer column for optimistic locking (raises `StaleObjectError`), `add_index ..., unique: true` — model-level `validates uniqueness` is not enough; `increment!` is racy, use `increment_counter`/`update_counters`.
- **JPA / Hibernate / Spring:** `@Lock(LockModeType.PESSIMISTIC_WRITE)` on a repository query (`SELECT ... FOR UPDATE`), `@Version` on the entity for optimistic locking (`OptimisticLockException` → retry), `@Modifying @Query("update Wallet w set w.balance = w.balance - :a where w.id = :id and w.balance >= :a")` and check the returned int, `@Transactional(isolation = Isolation.SERIALIZABLE)` with retry (`@Retryable`), `@Table(uniqueConstraints = ...)`.
- **Go / `database/sql`, ASP.NET (EF Core):** `UPDATE ... WHERE balance >= $1` + `RowsAffected()`; `SELECT ... FOR UPDATE` in `sql.Tx`; EF Core `[ConcurrencyCheck]`/`RowVersion` with `DbUpdateConcurrencyException` handling, or `ExecuteUpdateAsync(s => s.SetProperty(w => w.Balance, w => w.Balance - amt))` with a `Where` guard.
- **MongoDB / Redis:** `findOneAndUpdate({ _id, stock: { $gte: q } }, { $inc: { stock: -q } })`; transactions require replica sets; Redis `SET key val NX EX ttl` for single-flight, `DECRBY` + floor check or a Lua script for compound atomicity; do not `GET` then `SET` counters.
- **Cross-cutting:** keep an immutable ledger (append-only transactions with a unique `idempotency_key`; derive balance by summing, or maintain it in the same transaction) so money bugs are auditable; add a DB `CHECK (balance >= 0)` / `CHECK (stock >= 0)` as the last line of defence; give each state machine a single transition function and a `WHERE status = :from` guard; store prices as integer minor units; move limits into a shared `assertWithinPlan(tenant, 'projects')` called at the creation point of every path.
- **Regression test for every fix:** the concurrent test shown above must fail before and pass after (`verified_by: "test"` in REPORTING.md for fixed high/critical findings), run in the sandbox.

---

## C37 Application-specific risks

No checklist names every way a particular product can hurt its users. C37 is where those go, so a real risk is never dropped because it fits no other box. It is never `not-applicable`: every application has features whose own rules matter.

### Pass criteria
- Each distinctive feature (billing, invitations and sharing, exports and reports, admin and support tools, impersonation, integrations and OAuth apps, public profiles, search, notifications, referral and reward schemes, scheduling, anything domain-specific such as prescriptions, trades, grades, bookings) has written or evident trust rules, and the server enforces them.
- Abuse cases the owner would care about have a defense or a conscious decision: spam through invitations or notifications, scraping through search or public profiles, account enumeration through sharing UIs, reputation or rating manipulation, harassment features (blocking, reporting), fraud loops in referral rewards, data leaving through exports to third parties.
- Features that act on someone else's behalf (support impersonation, delegated access, shared workspaces, family or team accounts) record who acted and limit what can be done.

### How to check
1. From the inventory and the README/product copy, list the features and, for each, the sentence "only X may do Y to Z, and only when W". Seed one C37 ledger unit per feature (PROCESS.md).
2. For each rule, find where the server enforces it. Look for the cases checklists miss: a second path to the same action (API vs. admin panel vs. import job vs. webhook), a state the UI never shows (archived, suspended, pending, trial-expired), a role that exists in the database but not in the guards, a default that grants more than the docs say.
3. Ask the domain question: what would a dishonest user, an angry ex-member of a team, a competitor or a bot do with this feature? Trace the cheapest answer through the code.
4. When the rule itself is unclear, report the risky behaviour as a finding with `confidence: likely` and ask the owner in `needs_verification` (REPORTING.md, "Product decisions vs. findings").

### False-positive traps
- A behaviour that looks permissive but is the product's purpose (public profiles are public). Report only what crosses a boundary the product itself implies.
- Anything that fits a specific control belongs there: missing ownership check → C11, race on a counter → C22, cross-tenant leak → C30. Use C37 only when no control fits, and list related controls.

### Severity guide
By what the broken rule protects, exactly like the other controls: money or account takeover → high or critical; one user's private data to another → high; spam or abuse that harms reputation or deliverability → medium; nuisance with no lasting effect → low.

### Fix patterns
- Put the rule in one server-side function used by every path to the action (API, admin, jobs, imports), and test each path.
- Rate limits and quotas per feature where abuse scales (invitations per day, exports per hour, messages to non-contacts).
- Audit records for actions taken on someone's behalf (C16), with the actor and the subject.
- Make product decisions explicit: when the owner confirms a behaviour is intended, record it so later runs do not re-report it (the rejected candidate or `wont-fix` with the owner's reason).
