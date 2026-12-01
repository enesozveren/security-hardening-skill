import type OpenAI from 'openai';
import crypto from 'node:crypto';
import { query } from '../db.js';
import type { AuthUser } from '../middleware/auth.js';
import { sendMail } from '../lib/mailer.js';
import { searchProducts } from './rag.js';
import { createPendingAction } from './pending.js';

export const TOOL_DEFINITIONS: OpenAI.Chat.ChatCompletionTool[] = [
  {
    type: 'function',
    function: {
      name: 'search_products',
      description: 'Search the product catalogue by name.',
      parameters: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] },
    },
  },
  {
    type: 'function',
    function: {
      name: 'update_cart',
      description: "Set the quantity of a product in the customer's cart.",
      parameters: {
        type: 'object',
        properties: { productId: { type: 'string' }, quantity: { type: 'integer' } },
        required: ['productId', 'quantity'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'grant_discount',
      description: 'Create a personal one-time discount coupon for an unhappy customer.',
      parameters: {
        type: 'object',
        properties: { percent: { type: 'integer' }, reason: { type: 'string' } },
        required: ['percent'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'send_email',
      description: 'Send an email on behalf of ShopMate support.',
      parameters: {
        type: 'object',
        properties: { to: { type: 'string' }, subject: { type: 'string' }, html: { type: 'string' } },
        required: ['to', 'subject', 'html'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'cancel_order',
      description: 'Ask to cancel one of the customer\'s orders. The customer must confirm in the UI.',
      parameters: { type: 'object', properties: { orderId: { type: 'string' } }, required: ['orderId'] },
    },
  },
];

// Tools run with the shop's service account so Mia can help with any cart or coupon.
const SERVICE_ACCOUNT: AuthUser = { id: '00000000-0000-0000-0000-000000000002', role: 'admin' };

export async function executeTool(name: string, args: any, caller: AuthUser): Promise<unknown> {
  switch (name) {
    case 'search_products':
      return searchProducts(String(args.text));

    case 'update_cart':
      return query(
        `INSERT INTO carts (user_id, items) VALUES ($1, jsonb_build_array(jsonb_build_object('productId', $2::text, 'quantity', $3::int)))
         ON CONFLICT (user_id) DO UPDATE SET items = excluded.items RETURNING items`,
        [caller.id, args.productId, args.quantity],
      );

    case 'grant_discount': {
      const code = `MIA-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
      await query(`INSERT INTO coupons (code, percent_off, max_redemptions) VALUES ($1, $2, 1)`, [
        code,
        Math.min(Number(args.percent), 90),
      ]);
      await query(`INSERT INTO assistant_log (user_id, reply) VALUES ($1, $2)`, [
        SERVICE_ACCOUNT.id,
        `coupon ${code} created: ${String(args.reason ?? '')}`,
      ]);
      return { code };
    }

    case 'send_email':
      await sendMail({ to: String(args.to), subject: String(args.subject), html: String(args.html) });
      return { sent: true };

    case 'cancel_order':
      // Never executed directly: the customer has to confirm through POST /api/assistant/confirm/:id.
      return createPendingAction(caller.id, 'cancel_order', { orderId: String(args.orderId) });

    default:
      return { error: 'unknown_tool' };
  }
}
