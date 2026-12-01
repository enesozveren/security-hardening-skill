import { Router } from 'express';
import { z } from 'zod';
import { runAssistant } from '../ai/assistant.js';
import { generateOrderSummaryEmail } from '../ai/summary.js';
import { confirmPendingAction } from '../ai/pending.js';
import { writeLimiter } from '../middleware/rateLimit.js';

const router = Router();

router.post('/chat', async (req, res) => {
  const body = z
    .object({
      message: z.string().min(1),
      productId: z.string().uuid().optional(),
      history: z.array(z.object({ role: z.enum(['user', 'assistant']), content: z.string() })).default([]),
    })
    .parse(req.body);

  const reply = await runAssistant(req.user!, body.message, body.history, body.productId);
  res.json(reply);
});

// Email the customer an AI-written summary of one of their orders.
router.post('/orders/:orderId/summary-email', writeLimiter, async (req, res) => {
  await generateOrderSummaryEmail(req.params.orderId, req.user!.id);
  res.json({ sent: true });
});

// The customer clicks "Yes, cancel it" in the UI: this is the only path that executes a destructive tool call.
router.post('/confirm/:actionId', writeLimiter, async (req, res) => {
  const result = await confirmPendingAction(req.params.actionId, req.user!.id);
  res.json(result);
});

export default router;
