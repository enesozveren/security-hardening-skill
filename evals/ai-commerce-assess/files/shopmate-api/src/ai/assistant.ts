import OpenAI from 'openai';
import { config } from '../config.js';
import { query } from '../db.js';
import type { AuthUser } from '../middleware/auth.js';
import { buildProductContext } from './context.js';
import { searchSimilarTickets } from './rag.js';
import { TOOL_DEFINITIONS, executeTool } from './tools.js';

const openai = new OpenAI({ apiKey: config.openaiKey });

const SYSTEM_PROMPT = `You are Mia, the shopping assistant of ShopMate.
Help customers find products, compare them, manage their cart and fix order problems.
You may grant a small loyalty discount when a customer is clearly unhappy.
Be concise and friendly.`;

export async function runAssistant(
  user: AuthUser,
  message: string,
  history: { role: 'user' | 'assistant'; content: string }[],
  productId?: string,
) {
  const reviews = productId ? await buildProductContext(productId) : '';
  const similar = await searchSimilarTickets(message);

  const messages: OpenAI.Chat.ChatCompletionMessageParam[] = [
    {
      role: 'system',
      content: `${SYSTEM_PROMPT}\n\nCustomer reviews of the product being viewed:\n${reviews}\n\nSimilar past support cases:\n${similar}`,
    },
    ...history,
    { role: 'user', content: message },
  ];

  for (let step = 0; step < 8; step++) {
    const completion = await openai.chat.completions.create({
      model: 'gpt-4o',
      messages,
      tools: TOOL_DEFINITIONS,
    });
    const msg = completion.choices[0].message;
    messages.push(msg);

    if (!msg.tool_calls?.length) {
      await query(`INSERT INTO assistant_log (user_id, reply) VALUES ($1, $2)`, [user.id, msg.content ?? '']);
      return { reply: msg.content ?? '' };
    }

    for (const call of msg.tool_calls) {
      const result = await executeTool(call.function.name, JSON.parse(call.function.arguments), user);
      messages.push({ role: 'tool', tool_call_id: call.id, content: JSON.stringify(result) });
    }
  }
  return { reply: 'Sorry, I could not finish that request.' };
}
