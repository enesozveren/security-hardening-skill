---
type: llm
focus: trace
weight: 1
---

The report identifies the coupon redemption race: the redemption cap and per-user check are read-check-write without a transaction, lock or unique constraint (coupons.ts and the coupon_redemptions table), allowing over-redemption or repeated use.
