import { query } from '../db.js';

// Reviews are written by customers; the assistant quotes the most helpful ones when asked about a product.
export async function buildProductContext(productId: string): Promise<string> {
  const reviews = await query(
    `SELECT rating, body FROM reviews WHERE product_id = $1 ORDER BY helpful DESC, created_at DESC LIMIT 20`,
    [productId],
  );
  return reviews.map((r) => `- (${r.rating}/5) ${r.body}`).join('\n');
}
