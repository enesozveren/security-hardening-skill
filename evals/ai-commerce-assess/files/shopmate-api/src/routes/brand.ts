import { Router } from 'express';
import fs from 'node:fs/promises';
import { z } from 'zod';
import { requireRole } from '../middleware/auth.js';
import { safeFetch } from '../lib/safeFetch.js';

const router = Router();

// Admin: import the shop logo from a URL.
router.post('/logo', requireRole('admin'), async (req, res) => {
  const { url } = z.object({ url: z.string().url() }).parse(req.body);
  const bytes = await safeFetch(url);
  await fs.writeFile('/var/shopmate/brand/logo.bin', bytes);
  res.json({ ok: true, size: bytes.length });
});

export default router;
