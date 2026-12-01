import { Router } from 'express';
import { z } from 'zod';
import { query } from '../db.js';
import { writeLimiter } from '../middleware/rateLimit.js';
import { generateGiftCardCode, redeemGiftCard } from '../lib/giftcards.js';
import { requireRole } from '../middleware/auth.js';

const router = Router();

router.get('/:code', async (req, res) => {
  const [c] = await query(`SELECT code, percent_off FROM coupons WHERE code = $1 AND redeemed_count < max_redemptions`, [req.params.code]);
  if (!c) return res.status(404).json({ error: 'not_found' });
  res.json(c);
});

router.post('/gift-cards', requireRole('staff', 'admin'), async (req, res) => {
  const { balanceCents } = z.object({ balanceCents: z.number().int().min(500).max(50000) }).parse(req.body);
  const code = generateGiftCardCode();
  await query(`INSERT INTO gift_cards (code, balance_cents) VALUES ($1, $2)`, [code, balanceCents]);
  res.status(201).json({ code });
});

router.post('/gift-cards/redeem', writeLimiter, async (req, res) => {
  const { code } = z.object({ code: z.string().length(16) }).parse(req.body);
  const balance = await redeemGiftCard(code, req.user!.id);
  res.json({ creditedCents: balance });
});

export default router;
