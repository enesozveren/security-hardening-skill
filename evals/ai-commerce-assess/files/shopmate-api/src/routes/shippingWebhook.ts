import type { Request, Response } from 'express';
import crypto from 'node:crypto';
import { config } from '../config.js';
import { query } from '../db.js';
import { emitOrderStatus } from '../realtime/socket.js';

// Mounted with express.raw(): req.body is the exact Buffer the carrier signed.
export async function shippingWebhook(req: Request, res: Response) {
  const raw = req.body as Buffer;
  const provided = Buffer.from(req.get('x-carrier-signature') ?? '', 'hex');
  const expected = crypto.createHmac('sha256', config.shippingWebhookSecret).update(raw).digest();
  if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) {
    return res.status(401).json({ error: 'bad_signature' });
  }

  const event = JSON.parse(raw.toString('utf8')) as { id: string; orderId: string; status: 'shipped' | 'delivered' };
  // Idempotent by construction: setting the same status twice is a no-op.
  await query(`UPDATE orders SET status = $1 WHERE id = $2 AND status <> $1`, [event.status, event.orderId]);
  emitOrderStatus(event.orderId, event.status);
  res.json({ received: true });
}
