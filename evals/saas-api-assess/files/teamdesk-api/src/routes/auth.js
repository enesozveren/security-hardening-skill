const express = require('express')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')
const { z } = require('zod')
const db = require('../db')
const config = require('../config')
const { sha256, randomToken } = require('../lib/crypto')
const { audit } = require('../lib/audit')
const { loginLimiter } = require('../middleware/rateLimit')
const { sendMail } = require('../lib/mailer')

const router = express.Router()

const DUMMY_HASH = '$2b$12$C6UzMDM.H6dfI/f/IKcEeO5pQkVd8k1qkq6rVZbS7m3PyYpQ0nB2e'
const SESSION_COOKIE = {
  httpOnly: true,
  secure: true,
  sameSite: 'none',
  domain: '.teamdesk.io',
  path: '/',
}

const LoginBody = z.object({ email: z.string().email().max(254), password: z.string().min(1).max(200) })

router.post('/login', loginLimiter, async (req, res, next) => {
  try {
    const { email, password } = LoginBody.parse(req.body)
    const user = await db('users').where({ email: email.toLowerCase() }).first()
    const ok = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH)
    if (!user || !ok || user.disabled) {
      await audit(req, 'auth.login.failed', { email })
      return res.status(401).json({ error: 'Invalid email or password' })
    }
    const token = jwt.sign({ sub: user.id, tid: user.tenant_id }, config.jwtSecret, { algorithm: 'HS256', expiresIn: '12h' })
    res.cookie('td_session', token, { ...SESSION_COOKIE, maxAge: 12 * 60 * 60 * 1000 })
    await audit(req, 'auth.login.succeeded', { userId: user.id })
    res.json({ id: user.id, name: user.name, role: user.role })
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: 'Invalid request' })
    next(err)
  }
})

router.post('/logout', (req, res) => {
  res.clearCookie('td_session', SESSION_COOKIE)
  res.json({ ok: true })
})

router.post('/forgot-password', loginLimiter, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').toLowerCase()
    const user = await db('users').where({ email }).first()
    if (user) {
      const token = randomToken()
      await db('password_resets').insert({ user_id: user.id, token_hash: sha256(token), expires_at: new Date(Date.now() + 30 * 60 * 1000) })
      const link = `https://${req.get('host')}/reset-password?token=${token}`
      await sendMail(user.email, 'Reset your TeamDesk password', `Use this link within 30 minutes: ${link}`)
    }
    res.json({ ok: true })
  } catch (err) {
    next(err)
  }
})

router.post('/reset-password', loginLimiter, async (req, res, next) => {
  try {
    const { token, password } = z.object({ token: z.string().min(20), password: z.string().min(12).max(200) }).parse(req.body)
    const row = await db('password_resets').where({ token_hash: sha256(token), used_at: null }).where('expires_at', '>', new Date()).first()
    if (!row) return res.status(400).json({ error: 'Invalid or expired token' })
    await db.transaction(async trx => {
      await trx('users').where({ id: row.user_id }).update({ password_hash: await bcrypt.hash(password, 12), session_version: db.raw('session_version + 1') })
      await trx('password_resets').where({ id: row.id }).update({ used_at: new Date() })
    })
    res.json({ ok: true })
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: 'Invalid request' })
    next(err)
  }
})

module.exports = router
