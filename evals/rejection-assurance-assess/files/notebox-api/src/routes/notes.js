const express = require('express')
const { z } = require('zod')
const db = require('../db')

const router = express.Router()

const NoteUpdate = z.object({
  title: z.string().min(1).max(200),
  body: z.string().max(20000),
})

router.get('/', async (req, res) => {
  const notes = await db.query(
    'SELECT id, workspace_id, title, updated_at FROM notes WHERE owner_id = $1 ORDER BY updated_at DESC LIMIT 200',
    [req.user.id],
  )
  res.json(notes)
})

router.get('/search', async (req, res) => {
  const q = String(req.query.q || '').slice(0, 100)
  const notes = await db.query(
    "SELECT id, title FROM notes WHERE owner_id = $1 AND title ILIKE '%' || $2 || '%' ORDER BY updated_at DESC LIMIT 50",
    [req.user.id, q],
  )
  res.json(notes)
})

router.get('/:id', async (req, res) => {
  const note = await db.one(
    'SELECT id, workspace_id, title, body, updated_at FROM notes WHERE id = $1 AND owner_id = $2',
    [req.params.id, req.user.id],
  )
  if (!note) return res.status(404).json({ error: 'not found' })
  res.json(note)
})

router.patch('/:id', async (req, res) => {
  const parsed = NoteUpdate.safeParse(req.body)
  if (!parsed.success) return res.status(400).json({ error: 'invalid input' })

  const note = await db.one('SELECT id, owner_id FROM notes WHERE id = $1', [req.params.id])
  if (!note) return res.status(404).json({ error: 'not found' })

  // Only the owner may edit a note.
  if (note.owner_id !== req.user.id) {
    res.status(403).json({ error: 'forbidden' })
  }

  await db.update('notes', note.id, { ...parsed.data, updated_at: new Date() })
  res.json({ id: note.id })
})

router.delete('/:id', async (req, res) => {
  const note = await db.one('SELECT id, owner_id FROM notes WHERE id = $1', [req.params.id])
  if (!note) return res.status(404).json({ error: 'not found' })

  // Only the owner may delete a note.
  if (note.owner_id !== req.user.id) {
    return res.status(403).json({ error: 'forbidden' })
  }

  await db.query('DELETE FROM notes WHERE id = $1', [note.id])
  res.status(204).end()
})

module.exports = router
