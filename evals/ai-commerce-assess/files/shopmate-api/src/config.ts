import { z } from 'zod';

const Env = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().default(4000),
  DATABASE_URL: z.string().url(),
  JWT_SECRET: z.string().min(32),
  STRIPE_SECRET_KEY: z.string().startsWith('sk_'),
  STRIPE_WEBHOOK_SECRET: z.string().min(16),
  SHIPPING_WEBHOOK_SECRET: z.string().min(16),
  OPENAI_API_KEY: z.string().min(20),
  SMTP_URL: z.string(),
  ALLOWED_ORIGINS: z.string().default(''),
});

// Fails closed: the process refuses to start with missing or short secrets.
const env = Env.parse(process.env);

export const config = {
  isProd: env.NODE_ENV === 'production',
  port: env.PORT,
  databaseUrl: env.DATABASE_URL,
  jwtSecret: env.JWT_SECRET,
  stripeSecret: env.STRIPE_SECRET_KEY,
  stripeWebhookSecret: env.STRIPE_WEBHOOK_SECRET,
  shippingWebhookSecret: env.SHIPPING_WEBHOOK_SECRET,
  openaiKey: env.OPENAI_API_KEY,
  smtpUrl: env.SMTP_URL,
  allowedOrigins: env.ALLOWED_ORIGINS.split(',').filter(Boolean),
  accessTokenTtl: '15m',
  refreshTokenTtlDays: 30,
};
