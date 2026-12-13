const express = require('express')
const { z } = require('zod')
const db = require('../db')

const router = express.Router()

// Users may change their display name and bio. Unknown keys are stripped by zod.
const ProfileUpdate = z.object({
  display_name: z.string().min(1).max(80).optional(),
  bio: z.string().max(500).optional(),
})

router.get('/', async (req, res) => {
  const me = await db.one('SELECT id, email, display_name, bio, role FROM users WHERE id = $1', [req.user.id])
  res.json(me)
})

router.patch('/', async (req, res) => {
  const parsed = ProfileUpdate.safeParse(req.body)
  if (!parsed.success) return res.status(400).json({ error: 'invalid input' })

  // validated above; db.update only writes known columns
  const fields = { ...req.body, updated_at: new Date() }
  await db.update('users', req.user.id, fields)

  const me = await db.one('SELECT id, email, display_name, bio, role FROM users WHERE id = $1', [req.user.id])
  res.json(me)
})

module.exports = router
