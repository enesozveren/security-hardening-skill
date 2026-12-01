import OpenAI from 'openai';
import { config } from '../config.js';
import { query } from '../db.js';

const openai = new OpenAI({ apiKey: config.openaiKey });

async function embed(text: string): Promise<string> {
  const res = await openai.embeddings.create({ model: 'text-embedding-3-small', input: text.slice(0, 8000) });
  return `[${res.data[0].embedding.join(',')}]`;
}

// Past support tickets help Mia suggest fixes for recurring problems.
export async function searchSimilarTickets(text: string): Promise<string> {
  const vec = await embed(text);
  const rows = await query(
    `SELECT subject, body FROM support_tickets ORDER BY embedding <=> $1::vector LIMIT 5`,
    [vec],
  );
  return rows.map((r) => `* ${r.subject}: ${r.body}`).join('\n');
}

// Catalogue search: only published products are ever retrieved.
export async function searchProducts(text: string): Promise<{ id: string; name: string; price_cents: number }[]> {
  return query(
    `SELECT id, name, price_cents FROM products WHERE published AND name ILIKE $1 LIMIT 10`,
    [`%${text.slice(0, 80)}%`],
  );
}
