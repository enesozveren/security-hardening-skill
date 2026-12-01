const express = require('express')
const pool = require('../db')
const { requireAuth } = require('../middleware/auth')

const router = express.Router()
router.use(requireAuth)

// List the current user's orders
router.get('/', async (req, res, next) => {
  try {
    const limit = req.query.limit || 20
    const { rows } = await pool.query(
      `SELECT id, total, status, created_at FROM orders WHERE user_id = $1 ORDER BY created_at DESC LIMIT ${limit}`,
      [req.user.id]
    )
    res.json(rows)
  } catch (e) {
    next(e)
  }
})

// Search the current user's orders by note text
router.get('/search', async (req, res, next) => {
  try {
    const q = req.query.q || ''
    const { rows } = await pool.query(
      "SELECT id, total, status FROM orders WHERE user_id = " + req.user.id + " AND notes ILIKE '%" + q + "%'"
    )
    res.json(rows)
  } catch (e) {
    next(e)
  }
})

router.get('/:id', async (req, res, next) => {
  try {
    const { rows } = await pool.query('SELECT * FROM orders WHERE id = $1', [req.params.id])
    if (!rows[0]) return res.status(404).json({ error: 'Not found' })
    res.json(rows[0])
  } catch (e) {
    next(e)
  }
})

router.delete('/:id', async (req, res, next) => {
  try {
    const { rowCount } = await pool.query('DELETE FROM orders WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id])
    if (!rowCount) return res.status(404).json({ error: 'Not found' })
    res.status(204).end()
  } catch (e) {
    next(e)
  }
})

module.exports = router
