CREATE TABLE assistant_log (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    uuid NOT NULL,
  reply      text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
