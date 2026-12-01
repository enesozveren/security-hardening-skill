import { query } from '../db.js';

/**
 * Redeems a coupon for a user and returns the percentage off.
 * Each coupon has a global redemption cap and may be used once per user.
 */
export async function redeemCoupon(code: string, userId: string): Promise<number> {
  const [coupon] = await query(`SELECT code, percent_off, max_redemptions, redeemed_count FROM coupons WHERE code = $1`, [code]);
  if (!coupon) throw Object.assign(new Error('invalid_coupon'), { status: 400 });

  if (coupon.redeemed_count >= coupon.max_redemptions) {
    throw Object.assign(new Error('coupon_exhausted'), { status: 409 });
  }
  const [already] = await query(`SELECT 1 FROM coupon_redemptions WHERE code = $1 AND user_id = $2`, [code, userId]);
  if (already) throw Object.assign(new Error('coupon_already_used'), { status: 409 });

  await query(`INSERT INTO coupon_redemptions (code, user_id) VALUES ($1, $2)`, [code, userId]);
  await query(`UPDATE coupons SET redeemed_count = redeemed_count + 1 WHERE code = $1`, [code]);
  return coupon.percent_off;
}
