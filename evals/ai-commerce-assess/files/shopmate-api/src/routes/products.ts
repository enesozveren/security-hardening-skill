import { Router } from 'express';
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { z } from 'zod';
import { query } from '../db.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { generateThumbnail } from '../lib/thumbs.js';

const router = Router();

const SORTS: Record<string, string> = {
  newest: 'created_at DESC',
  price_asc: 'price_cents ASC',
  price_desc: 'price_cents DESC',
  name: 'name ASC',
};

router.get('/', async (req, res) => {
  const q = String(req.query.q ?? '').slice(0, 100);
  const orderBy = SORTS[String(req.query.sort)] ?? SORTS.newest;
  // `orderBy` only ever comes from the SORTS allowlist above; values are bound parameters.
  const rows = await query(
    `SELECT id, name, price_cents, image_path FROM products
     WHERE published AND name ILIKE $1
     ORDER BY ${orderBy} LIMIT 50`,
    [`%${q.replace(/[%_]/g, '\\$&')}%`],
  );
  res.json(rows);
});

router.get('/:id/reviews', async (req, res) => {
  const rows = await query(
    `SELECT id, rating, body, helpful FROM reviews WHERE product_id = $1 ORDER BY created_at DESC LIMIT 50`,
    [req.params.id],
  );
  res.json(rows);
});

router.post('/:id/reviews', requireAuth, async (req, res) => {
  const body = z.object({ rating: z.number().int().min(1).max(5), body: z.string().min(1).max(2000) }).parse(req.body);
  await query(`INSERT INTO reviews (product_id, user_id, rating, body) VALUES ($1, $2, $3, $4)`, [
    req.params.id, req.user!.id, body.rating, body.body,
  ]);
  res.status(201).json({ ok: true });
});

// Staff: import a product image from a supplier URL.
router.post('/:id/image-import', requireAuth, requireRole('staff', 'admin'), async (req, res) => {
  const { url } = z.object({ url: z.string().url() }).parse(req.body);

  const upstream = await fetch(url, { redirect: 'follow' });
  if (!upstream.ok) return res.status(502).json({ error: 'fetch_failed', status: upstream.status });
  const bytes = Buffer.from(await upstream.arrayBuffer());

  const file = `${crypto.randomUUID()}.img`;
  await fs.writeFile(path.join('/var/shopmate/images', file), bytes);
  await query(`UPDATE products SET image_path = $1 WHERE id = $2`, [file, req.params.id]);
  await generateThumbnail(path.join('/var/shopmate/images', file));
  res.json({ image: `/images/${file}` });
});

export default router;
