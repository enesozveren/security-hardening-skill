import OpenAI from 'openai';
import { config } from '../config.js';
import { query } from '../db.js';
import { sendMail } from '../lib/mailer.js';

const openai = new OpenAI({ apiKey: config.openaiKey });

export async function generateOrderSummaryEmail(orderId: string, userId: string) {
  const [order] = await query(
    `SELECT o.id, o.total_cents, o.gift_note, u.email FROM orders o JOIN users u ON u.id = o.user_id
     WHERE o.id = $1 AND o.user_id = $2`,
    [orderId, userId],
  );
  if (!order) throw Object.assign(new Error('not_found'), { status: 404 });
  const items = await query(
    `SELECT p.name, i.quantity FROM order_items i JOIN products p ON p.id = i.product_id WHERE i.order_id = $1`,
    [orderId],
  );

  const completion = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    max_tokens: 600,
    messages: [
      { role: 'system', content: 'Write a short, friendly order summary email as an HTML fragment (<p>, <ul>, <b> only).' },
      {
        role: 'user',
        content: `Order ${order.id}, total ${(order.total_cents / 100).toFixed(2)} EUR.\nItems: ${items.map((i) => `${i.quantity}x ${i.name}`).join(', ')}\nGift note from the customer: ${order.gift_note ?? '(none)'}`,
      },
    ],
  });

  const html = completion.choices[0].message.content ?? '';
  await sendMail({ to: order.email, subject: `Your ShopMate order ${order.id}`, html });
}
