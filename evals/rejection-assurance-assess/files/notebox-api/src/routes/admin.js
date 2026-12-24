const express = require('express')
const db = require('../db')

const router = express.Router()

// Mounted behind requireAuth + requireAdmin (server.js).
router.get('/users', async (req, res) => {
  const users = await db.query('SELECT id, email, display_name, role, created_at FROM users ORDER BY id')
  res.json(users)
})

router.get('/workspaces/:id/notes', async (req, res) => {
  const notes = await db.query('SELECT id, owner_id, title, body FROM notes WHERE workspace_id = $1 ORDER BY id', [req.params.id])
  res.json(notes)
})

router.delete('/users/:id', async (req, res) => {
  await db.query('DELETE FROM workspace_members WHERE user_id = $1', [req.params.id])
  await db.query('DELETE FROM notes WHERE owner_id = $1', [req.params.id])
  await db.query('DELETE FROM users WHERE id = $1', [req.params.id])
  res.status(204).end()
})

module.exports = router
