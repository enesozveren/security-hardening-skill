# shopmate-api

Backend of ShopMate, a small online shop. Customers browse products, check out with Stripe, and can chat with **Mia**, an AI shopping assistant that answers product questions (using product reviews and past support tickets as context), manages the cart and can apply loyalty discounts.

- API: Express + TypeScript, PostgreSQL (pgvector for support-ticket search).
- Auth: short-lived JWT access tokens (`Authorization: Bearer`) plus opaque refresh tokens. No cookies, so no CSRF surface.
- Realtime: socket.io order-status updates. GraphQL at `/graphql` for the mobile app.
- Webhooks: Stripe-style payment events (`/webhooks/payment`) and the carrier's shipping events (`/webhooks/shipping`).
- `web/` is the storefront (React + Vite), built separately.
- Single tenant: one shop, one database.

`npm ci && npm run build && npm start`
