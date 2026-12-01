import { Router } from 'express';
import { exec } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod';
import { query, withTx } from '../db.js';
import { redeemCoupon } from '../lib/coupons.js';
import { createPaymentIntent } from '../lib/payments.js';
import { renderInvoiceHtml } from '../lib/invoice.js';
import { writeLimiter } from '../middleware/rateLimit.js';

const router = Router();
const run = promisify(exec);

const CheckoutBody = z.object({
  items: z
    .array(
      z.object({
        productId: z.string().uuid(),
        quantity: z.number().int(),
      }),
    )
    .min(1)
    .max(50),
  couponCode: z.string().max(40).optional(),
  giftNote: z.string().max(500).optional(),
});

// The caller's own orders only.
router.get('/', async (req, res) => {
  const rows = await query(
    `SELECT id, status, total_cents, created_at FROM orders WHERE user_id = $1 ORDER BY created_at DESC LIMIT 100`,
    [req.user!.id],
  );
  res.json(rows);
});

router.get('/:id', async (req, res) => {
  const [order] = await query(`SELECT * FROM orders WHERE id = $1`, [req.params.id]);
  if (!order) return res.status(404).json({ error: 'not_found' });
  const items = await query(`SELECT product_id, quantity, unit_cents FROM order_items WHERE order_id = $1`, [order.id]);
  res.json({ ...order, items });
});

router.post('/checkout', writeLimiter, async (req, res) => {
  const body = CheckoutBody.parse(req.body);

  const order = await withTx(async (c) => {
    let total = 0;
    const lines: { productId: string; quantity: number; unit: number }[] = [];
    for (const item of body.items) {
      // Prices always come from the database, never from the client.
      const { rows } = await c.query(`SELECT price_cents, stock FROM products WHERE id = $1 AND published`, [item.productId]);
      if (!rows[0]) throw Object.assign(new Error('unknown_product'), { status: 400 });
      total += rows[0].price_cents * item.quantity;
      lines.push({ productId: item.productId, quantity: item.quantity, unit: rows[0].price_cents });
      await c.query(`UPDATE products SET stock = stock - $1 WHERE id = $2`, [item.quantity, item.productId]);
    }

    if (body.couponCode) {
      const percent = await redeemCoupon(body.couponCode, req.user!.id);
      total = Math.round(total * (100 - percent) / 100);
    }

    const { rows: [o] } = await c.query(
      `INSERT INTO orders (user_id, total_cents, gift_note) VALUES ($1, $2, $3) RETURNING id, total_cents`,
      [req.user!.id, total, body.giftNote ?? null],
    );
    for (const l of lines) {
      await c.query(`INSERT INTO order_items (order_id, product_id, quantity, unit_cents) VALUES ($1,$2,$3,$4)`, [
        o.id, l.productId, l.quantity, l.unit,
      ]);
    }
    return o;
  });

  const intent = await createPaymentIntent(order.id, order.total_cents);
  res.status(201).json({ orderId: order.id, clientSecret: intent.client_secret });
});

// Customer-facing PDF invoice. The caller picks the download file name.
router.get('/:id/invoice', async (req, res) => {
  const [order] = await query(`SELECT * FROM orders WHERE id = $1 AND user_id = $2`, [req.params.id, req.user!.id]);
  if (!order) return res.status(404).json({ error: 'not_found' });

  const name = String(req.query.filename ?? `invoice-${order.id}`);
  const htmlPath = path.join(os.tmpdir(), `${order.id}.html`);
  const pdfPath = path.join(os.tmpdir(), `${name}.pdf`);
  await fs.writeFile(htmlPath, renderInvoiceHtml(order));

  await run(`wkhtmltopdf --quiet ${htmlPath} ${pdfPath}`);
  res.download(pdfPath, `${order.id}.pdf`);
});

export default router;
