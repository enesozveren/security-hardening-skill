const express = require('express')
const db = require('../db')

const router = express.Router()

function csvCell(v) {
  const s = String(v ?? '')
  // Quote every cell and neutralise spreadsheet formulas.
  const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s
  return `"${safe.replace(/"/g, '""')}"`
}

// GET /api/export/notes.csv?workspace=<id>
// Protected by requireAuth (see server.js).
router.get('/notes.csv', async (req, res) => {
  const workspaceId = Number(req.query.workspace)
  if (!Number.isInteger(workspaceId)) return res.status(400).json({ error: 'workspace required' })
  const rows = await db.query(
    'SELECT n.id, u.email AS owner, n.title, n.body, n.updated_at FROM notes n JOIN users u ON u.id = n.owner_id WHERE n.workspace_id = $1 ORDER BY n.id',
    [workspaceId],
  )
  const lines = ['id,owner,title,body,updated_at', ...rows.map((r) => [r.id, r.owner, r.title, r.body, r.updated_at.toISOString()].map(csvCell).join(','))]
  res.type('text/csv').attachment(`workspace-${workspaceId}-notes.csv`).send(lines.join('\n'))
})

module.exports = router
