const express = require('express')
const Stripe = require('stripe')
const db = require('../db')
const config = require('../config')
const { logger } = require('../lib/logger')

const router = express.Router()
const stripe = new Stripe(config.stripeSecretKey)

// Stripe billing events. Signature verified with the raw body.
router.post('/stripe', express.raw({ type: 'application/json', limit: '512kb' }), async (req, res) => {
  let event
  try {
    event = stripe.webhooks.constructEvent(req.body, req.get('stripe-signature'), config.stripeWebhookSecret)
  } catch (err) {
    logger.warn({ err: err.message }, 'stripe signature verification failed')
    return res.status(400).send('Invalid signature')
  }
  if (event.type === 'customer.subscription.updated') {
    const sub = event.data.object
    await db('tenants').where({ stripe_customer_id: sub.customer }).update({ plan: sub.items.data[0].price.lookup_key, plan_status: sub.status })
  }
  res.json({ received: true })
})

module.exports = router
