import Stripe from 'stripe';
import { config } from '../config.js';

const stripe = new Stripe(config.stripeSecret);

export async function createPaymentIntent(orderId: string, amountCents: number) {
  return stripe.paymentIntents.create(
    { amount: amountCents, currency: 'eur', metadata: { orderId } },
    { idempotencyKey: `pi-${orderId}` },
  );
}
