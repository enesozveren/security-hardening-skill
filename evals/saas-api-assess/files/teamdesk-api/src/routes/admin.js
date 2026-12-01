const express = require('express')
const jwt = require('jsonwebtoken')
const db = require('../db')
const config = require('../config')
const { requireRole } = require('../middleware/auth')
const { audit } = require('../lib/audit')

// Platform staff only (TeamDesk employees with role "superadmin").
const router = express.Router()
router.use(requireRole('superadmin'))

router.get('/tenants', async (req, res, next) => {
  try {
    res.json(await db('tenants').select('id', 'name', 'subdomain', 'plan', 'plan_status', 'stripe_customer_id', 'created_at'))
  } catch (err) {
    next(err)
  }
})

// Log in as a customer's user to reproduce a support issue.
router.post('/impersonate/:userId', async (req, res, next) => {
  try {
    const target = await db('users').where({ id: req.params.userId }).first()
    if (!target) return res.status(404).json({ error: 'Not found' })
    const token = jwt.sign({ sub: target.id, tid: target.tenant_id, imp: req.user && req.user.id }, config.jwtSecret, { algorithm: 'HS256', expiresIn: '1h' })
    await audit(req, 'admin.impersonate', { targetId: target.id })
    res.json({ token })
  } catch (err) {
    next(err)
  }
})

module.exports = router
