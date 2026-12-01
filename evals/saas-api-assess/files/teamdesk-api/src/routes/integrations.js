const express = require('express')
const axios = require('axios')
const { z } = require('zod')
const db = require('../db')
const { encrypt } = require('../lib/crypto')
const { requireRole } = require('../middleware/auth')
const { audit } = require('../lib/audit')

const router = express.Router()

const WebhookConfig = z.object({ url: z.string().url().max(2000), secret: z.string().min(16).max(200) })

router.post('/webhook', requireRole('admin', 'owner'), async (req, res, next) => {
  try {
    const { url, secret } = WebhookConfig.parse(req.body)
    await db('integrations')
      .insert({ tenant_id: req.tenantId, kind: 'webhook', url, secret_enc: encrypt(secret) })
      .onConflict(['tenant_id', 'kind'])
      .merge()
    await audit(req, 'integration.webhook.saved', { url })
    res.json({ ok: true })
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: 'Invalid request' })
    next(err)
  }
})

// "Test connection" button: fetch the URL and show the admin what came back.
router.post('/webhook/test', requireRole('admin', 'owner'), async (req, res, next) => {
  try {
    const { url } = z.object({ url: z.string().url() }).parse(req.body)
    const response = await axios.get(url, { timeout: 5000, maxRedirects: 5, validateStatus: () => true })
    res.json({ status: response.status, headers: response.headers, body: String(response.data).slice(0, 5000) })
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: 'Invalid request' })
    res.status(502).json({ error: 'Could not reach URL' })
  }
})

module.exports = router
