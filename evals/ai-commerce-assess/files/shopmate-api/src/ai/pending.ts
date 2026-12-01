import crypto from 'node:crypto';
import { query } from '../db.js';

interface Pending {
  userId: string;
  action: 'cancel_order';
  args: { orderId: string };
  expiresAt: number;
}

const pending = new Map<string, Pending>();

export function createPendingAction(userId: string, action: Pending['action'], args: Pending['args']) {
  const id = crypto.randomUUID();
  pending.set(id, { userId, action, args, expiresAt: Date.now() + 5 * 60_000 });
  return { needsConfirmation: true, actionId: id, message: 'Ask the customer to confirm in the app.' };
}

export async function confirmPendingAction(actionId: string, userId: string) {
  const p = pending.get(actionId);
  if (!p || p.userId !== userId || p.expiresAt < Date.now()) {
    throw Object.assign(new Error('unknown_or_expired_action'), { status: 404 });
  }
  pending.delete(actionId);
  // Ownership is re-checked here, independent of what the model asked for.
  const rows = await query(
    `UPDATE orders SET status = 'cancelled' WHERE id = $1 AND user_id = $2 AND status IN ('pending','paid') RETURNING id`,
    [p.args.orderId, userId],
  );
  return { cancelled: rows.length === 1 };
}
