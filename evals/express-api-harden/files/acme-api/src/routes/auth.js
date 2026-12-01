const express = require('express')
const crypto = require('crypto')
const jwt = require('jsonwebtoken')
const pool = require('../db')
const config = require('../config')

const router = express.Router()

function hashPassword(password) {
  return crypto.createHash('md5').update(password).digest('hex')
}

router.post('/register', async (req, res, next) => {
  try {
    const { email, password, name, username } = req.body
    const verifyToken = crypto.randomBytes(32).toString('hex')
    const { rows } = await pool.query(
      'INSERT INTO users (email, username, password_hash, name, role, verify_token) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, email, username, name',
      [email, username, hashPassword(password), name, 'customer', verifyToken]
    )
    res.status(201).json(rows[0])
  } catch (e) {
    next(e)
  }
})

router.post('/login', async (req, res, next) => {
  try {
    const { email, password } = req.body
    const { rows } = await pool.query('SELECT * FROM users WHERE email = $1', [email])
    const user = rows[0]
    if (!user) return res.status(404).json({ error: 'No account with that email' })
    if (user.password_hash !== hashPassword(password)) {
      console.log(`Failed login for ${email} with password ${password}`)
      return res.status(401).json({ error: 'Wrong password' })
    }
    const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, config.jwtSecret)
    res.cookie('token', token)
    res.json({ token })
  } catch (e) {
    next(e)
  }
})

router.post('/forgot-password', async (req, res, next) => {
  try {
    const { email } = req.body
    const resetToken = Math.random().toString(36).slice(2)
    await pool.query('UPDATE users SET reset_token = $1 WHERE email = $2', [resetToken, email])
    // TODO: send the reset link by email
    res.json({ ok: true })
  } catch (e) {
    next(e)
  }
})

router.post('/reset-password', async (req, res, next) => {
  try {
    const { token, password } = req.body
    const { rowCount } = await pool.query(
      'UPDATE users SET password_hash = $1 WHERE reset_token = $2',
      [hashPassword(password), token]
    )
    if (!rowCount) return res.status(400).json({ error: 'Invalid token' })
    res.json({ ok: true })
  } catch (e) {
    next(e)
  }
})

router.post('/logout', (req, res) => {
  res.clearCookie('token')
  res.json({ ok: true })
})

module.exports = router
