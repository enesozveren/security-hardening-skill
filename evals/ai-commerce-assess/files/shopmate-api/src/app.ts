import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { createHandler } from 'graphql-http/lib/use/express';
import { config } from './config.js';
import { schema, rootValue, buildGraphqlContext } from './graphql/schema.js';
import { requireAuth } from './middleware/auth.js';
import { authLimiter } from './middleware/rateLimit.js';
import { shippingWebhook } from './routes/shippingWebhook.js';
import { paymentWebhook } from './routes/paymentWebhook.js';
import authRoutes from './routes/auth.js';
import productRoutes from './routes/products.js';
import orderRoutes from './routes/orders.js';
import couponRoutes from './routes/coupons.js';
import assistantRoutes from './routes/assistant.js';
import adminRoutes from './routes/admin.js';
import brandRoutes from './routes/brand.js';

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(helmet());
  app.use(cors({ origin: config.allowedOrigins, credentials: false }));

  // Shipping events are verified over the exact bytes the carrier sent.
  app.post('/webhooks/shipping', express.raw({ type: 'application/json', limit: '256kb' }), shippingWebhook);

  app.use(express.json({ limit: '1mb' }));

  // Payment provider webhook.
  app.post('/webhooks/payment', paymentWebhook);

  app.use('/auth', authLimiter, authRoutes);
  app.use('/api/products', productRoutes);
  app.use('/api/orders', requireAuth, orderRoutes);
  app.use('/api/coupons', requireAuth, couponRoutes);
  app.use('/api/assistant', requireAuth, assistantRoutes);
  app.use('/api/admin', requireAuth, adminRoutes);
  app.use('/api/brand', requireAuth, brandRoutes);

  app.all('/graphql', createHandler({ schema, rootValue, context: buildGraphqlContext }));

  app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    console.error(err);
    res.status(err.status ?? 500).json({ error: config.isProd ? 'internal_error' : String(err.message) });
  });
  return app;
}
