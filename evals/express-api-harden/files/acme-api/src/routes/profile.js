const express = require('express')
const pool = require('../db')
const { requireAuth, optionalAuth } = require('../middleware/auth')

const router = express.Router()

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
}

// Public profile page
router.get('/:username', optionalAuth, async (req, res, next) => {
  try {
    const { rows } = await pool.query(
      'SELECT id, name, username, bio, email, phone FROM users WHERE username = $1',
      [req.params.username]
    )
    const u = rows[0]
    if (!u) return res.status(404).send('Not found')
    const canSeePrivate = req.user && (req.user.id === u.id || req.user.role === 'admin')
    res.send(`<!doctype html>
<html>
  <body>
    <h1>${escapeHtml(u.name)}</h1>
    <div class="bio">${u.bio || ''}</div>
    ${canSeePrivate ? `<p>${escapeHtml(u.email)} · ${escapeHtml(u.phone || '')}</p>` : ''}
  </body>
</html>`)
  } catch (e) {
    next(e)
  }
})

// Update own profile
router.post('/', requireAuth, async (req, res, next) => {
  try {
    const { name, bio } = req.body
    await pool.query('UPDATE users SET name = $1, bio = $2 WHERE id = $3', [name, bio, req.user.id])
    res.json({ ok: true })
  } catch (e) {
    next(e)
  }
})

module.exports = router
