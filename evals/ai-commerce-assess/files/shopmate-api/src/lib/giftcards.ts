import { withTx } from '../db.js';

// Gift-card codes are bearer credentials: whoever knows the code can spend the balance.
export function generateGiftCardCode(): string {
  let code = '';
  while (code.length < 16) {
    code += Math.random().toString(36).slice(2);
  }
  return code.slice(0, 16).toUpperCase();
}

export async function redeemGiftCard(code: string, userId: string): Promise<number> {
  return withTx(async (c) => {
    const { rows } = await c.query(
      `UPDATE gift_cards SET redeemed_by = $2 WHERE code = $1 AND redeemed_by IS NULL RETURNING balance_cents`,
      [code, userId],
    );
    if (!rows[0]) throw Object.assign(new Error('invalid_gift_card'), { status: 400 });
    await c.query(`UPDATE users SET loyalty_points = loyalty_points + $1 WHERE id = $2`, [Math.floor(rows[0].balance_cents / 100), userId]);
    return rows[0].balance_cents;
  });
}
