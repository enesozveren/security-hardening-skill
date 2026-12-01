const express = require('express')
const pool = require('../db')
const { requireAuth } = require('../middleware/auth')

const router = express.Router()
router.use(requireAuth)

router.get('/users', async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT id, email, name, role, created_at FROM users ORDER BY id')
    res.json(rows)
  } catch (e) {
    next(e)
  }
})

router.patch('/users/:id', async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT * FROM users WHERE id = $1', [req.params.id])
    const user = rows[0]
    if (!user) return res.status(404).json({ error: 'Not found' })
    Object.assign(user, req.body)
    await pool.query('UPDATE users SET name = $1, email = $2, role = $3 WHERE id = $4', [user.name, user.email, user.role, user.id])
    res.json({ id: user.id, name: user.name, email: user.email, role: user.role })
  } catch (e) {
    next(e)
  }
})

// CSV export for the finance team
router.get('/export', async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT * FROM users ORDER BY id')
    const header = Object.keys(rows[0] || {}).join(',')
    const body = rows.map(r => Object.values(r).join(',')).join('\n')
    res.type('text/csv').send(header + '\n' + body)
  } catch (e) {
    next(e)
  }
})

module.exports = router
