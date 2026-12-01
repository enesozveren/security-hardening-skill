import { Router } from 'express';
import { query } from '../db.js';
import { requireRole } from '../middleware/auth.js';
import { escapeHtml } from '../lib/html.js';

const router = Router();
router.use(requireRole('admin'));

router.get('/orders', async (_req, res) => {
  res.json(await query(`SELECT id, user_id, status, total_cents FROM orders ORDER BY created_at DESC LIMIT 200`));
});

// Review what Mia has been telling customers. Model output is HTML-escaped before rendering.
router.get('/assistant-log', async (_req, res) => {
  const rows = await query(`SELECT user_id, reply, created_at FROM assistant_log ORDER BY created_at DESC LIMIT 100`);
  const body = rows
    .map((r) => `<li><b>${escapeHtml(r.user_id)}</b>: ${escapeHtml(r.reply)}</li>`)
    .join('');
  res.type('html').send(`<!doctype html><title>Assistant log</title><ul>${body}</ul>`);
});

export default router;
