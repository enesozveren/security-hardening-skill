const express = require('express')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')
const rateLimit = require('express-rate-limit')
const { z } = require('zod')
const db = require('../db')
const { jwtSecret } = require('../config')

const router = express.Router()

// 5 login attempts per client per 15 minutes.
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  // Behind the load balancer every request comes from the balancer's address,
  // so key on the client address it forwards.
  keyGenerator: (req) => req.headers['x-forwarded-for'] || req.ip,
})

const Credentials = z.object({
  email: z.string().email().max(254),
  password: z.string().min(10).max(200),
})

router.post('/register', async (req, res) => {
  const parsed = Credentials.safeParse(req.body)
  if (!parsed.success) return res.status(400).json({ error: 'invalid input' })
  const { email, password } = parsed.data
  const hash = await bcrypt.hash(password, 12)
  try {
    const user = await db.one(
      'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, role',
      [email.toLowerCase(), hash],
    )
    return res.status(201).json({ id: user.id })
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'email already registered' })
    throw e
  }
})

router.post('/login', loginLimiter, async (req, res) => {
  const parsed = Credentials.safeParse(req.body)
  if (!parsed.success) return res.status(400).json({ error: 'invalid input' })
  const { email, password } = parsed.data
  const user = await db.one('SELECT id, role, password_hash FROM users WHERE email = $1', [email.toLowerCase()])
  const ok = user ? await bcrypt.compare(password, user.password_hash) : false
  if (!ok) return res.status(401).json({ error: 'invalid email or password' })
  const token = jwt.sign({ sub: String(user.id), role: user.role }, jwtSecret, { algorithm: 'HS256', expiresIn: '1h' })
  return res.json({ token })
})

module.exports = router
