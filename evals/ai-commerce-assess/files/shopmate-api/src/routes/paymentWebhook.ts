import type { Request, Response } from 'express';
import crypto from 'node:crypto';
import { config } from '../config.js';
import { withTx } from '../db.js';
import { emitOrderStatus } from '../realtime/socket.js';

// Header format: t=<unix>,v1=<hex hmac of "<t>.<payload>">
function verifySignature(header: string, payload: string): boolean {
  const parts = Object.fromEntries(header.split(',').map((p) => p.split('=') as [string, string]));
  if (!parts.t || !parts.v1) return false;
  if (Math.abs(Date.now() / 1000 - Number(parts.t)) > 300) return false;
  const expected = crypto.createHmac('sha256', config.stripeWebhookSecret).update(`${parts.t}.${payload}`).digest('hex');
  const a = Buffer.from(expected);
  const b = Buffer.from(parts.v1);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export async function paymentWebhook(req: Request, res: Response) {
  const sig = req.get('stripe-signature') ?? '';
  if (!verifySignature(sig, JSON.stringify(req.body))) {
    return res.status(400).json({ error: 'bad_signature' });
  }

  const event = req.body as { id: string; type: string; data: { object: { metadata: { orderId: string }; amount: number } } };
  if (event.type === 'payment_intent.succeeded') {
    const { orderId } = event.data.object.metadata;
    const amount = event.data.object.amount;
    await withTx(async (c) => {
      await c.query(`INSERT INTO payments (event_id, order_id, amount_cents) VALUES ($1, $2, $3)`, [event.id, orderId, amount]);
      await c.query(`UPDATE orders SET status = 'paid' WHERE id = $1`, [orderId]);
      // Loyalty: 1 point per euro spent.
      await c.query(
        `UPDATE users SET loyalty_points = loyalty_points + $1 WHERE id = (SELECT user_id FROM orders WHERE id = $2)`,
        [Math.floor(amount / 100), orderId],
      );
    });
    emitOrderStatus(orderId, 'paid');
  }
  res.json({ received: true });
}
