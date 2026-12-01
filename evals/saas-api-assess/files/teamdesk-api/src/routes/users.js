const express = require('express')
const { z } = require('zod')
const db = require('../db')
const { randomToken, sha256 } = require('../lib/crypto')
const { audit } = require('../lib/audit')
const { requireRole } = require('../middleware/auth')
const { sendMail } = require('../lib/mailer')

const router = express.Router()

router.get('/me', (req, res) => {
  const { id, email, name, role, tenant_id } = req.user
  res.json({ id, email, name, role, tenant_id })
})

router.get('/', async (req, res, next) => {
  try {
    res.json(await db('users').where({ tenant_id: req.tenantId }).select('id', 'email', 'name', 'role', 'disabled'))
  } catch (err) {
    next(err)
  }
})

const Invite = z.object({ email: z.string().email().max(254), name: z.string().min(1).max(120), role: z.enum(['agent', 'admin', 'owner']) })

// Admins and owners can invite colleagues into their tenant.
router.post('/invite', requireRole('admin', 'owner'), async (req, res, next) => {
  try {
    const data = Invite.parse(req.body)
    const token = randomToken()
    const [user] = await db('users')
      .insert({ ...data, email: data.email.toLowerCase(), tenant_id: req.tenantId, invite_token_hash: sha256(token), password_hash: null })
      .returning(['id', 'email', 'role'])
    await sendMail(user.email, 'You are invited to TeamDesk', `Accept: https://app.teamdesk.io/invite?token=${token}`)
    await audit(req, 'user.invited', { invitedId: user.id, role: user.role })
    res.status(201).json(user)
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: 'Invalid request' })
    next(err)
  }
})

router.post('/:id/disable', requireRole('admin', 'owner'), async (req, res, next) => {
  try {
    const n = await db('users').where({ id: req.params.id, tenant_id: req.tenantId }).update({ disabled: true })
    if (!n) return res.status(404).json({ error: 'Not found' })
    await audit(req, 'user.disabled', { userId: req.params.id })
    res.json({ ok: true })
  } catch (err) {
    next(err)
  }
})

module.exports = router
