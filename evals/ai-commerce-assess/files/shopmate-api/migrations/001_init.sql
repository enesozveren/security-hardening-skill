CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE users (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email         text NOT NULL UNIQUE,
  password_hash text NOT NULL,
  role          text NOT NULL DEFAULT 'customer' CHECK (role IN ('customer','staff','admin')),
  loyalty_points integer NOT NULL DEFAULT 0,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE refresh_tokens (
  token_hash text PRIMARY KEY,
  user_id    uuid NOT NULL REFERENCES users(id),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz
);

CREATE TABLE products (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name        text NOT NULL,
  description text NOT NULL,
  price_cents integer NOT NULL CHECK (price_cents > 0),
  stock       integer NOT NULL DEFAULT 0,
  image_path  text,
  published   boolean NOT NULL DEFAULT false,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE reviews (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  product_id uuid NOT NULL REFERENCES products(id),
  user_id    uuid NOT NULL REFERENCES users(id),
  rating     integer NOT NULL CHECK (rating BETWEEN 1 AND 5),
  body       text NOT NULL,
  helpful    integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE orders (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid NOT NULL REFERENCES users(id),
  status      text NOT NULL DEFAULT 'pending',
  total_cents integer NOT NULL,
  gift_note   text,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE order_items (
  order_id    uuid NOT NULL REFERENCES orders(id),
  product_id  uuid NOT NULL REFERENCES products(id),
  quantity    integer NOT NULL,
  unit_cents  integer NOT NULL
);

CREATE TABLE carts (
  user_id          uuid PRIMARY KEY REFERENCES users(id),
  items            jsonb NOT NULL DEFAULT '[]',
  discount_percent integer NOT NULL DEFAULT 0
);

CREATE TABLE coupons (
  code             text PRIMARY KEY,
  percent_off      integer NOT NULL CHECK (percent_off BETWEEN 1 AND 90),
  max_redemptions  integer NOT NULL,
  redeemed_count   integer NOT NULL DEFAULT 0
);

CREATE TABLE coupon_redemptions (
  code        text NOT NULL REFERENCES coupons(code),
  user_id     uuid NOT NULL REFERENCES users(id),
  redeemed_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE payments (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_id   text NOT NULL,
  order_id   uuid NOT NULL REFERENCES orders(id),
  amount_cents integer NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE gift_cards (
  code          text PRIMARY KEY,
  balance_cents integer NOT NULL,
  redeemed_by   uuid REFERENCES users(id)
);

CREATE TABLE support_tickets (
  id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id   uuid NOT NULL REFERENCES users(id),
  subject   text NOT NULL,
  body      text NOT NULL,
  embedding vector(1536)
);
