const jwt = require('jsonwebtoken')
const { jwtSecret } = require('../config')

// Verifies the bearer token and loads the user id and role from it.
function requireAuth(req, res, next) {
  const header = req.get('authorization') || ''
  const token = header.startsWith('Bearer ') ? header.slice(7) : null
  if (!token) return res.status(401).json({ error: 'authentication required' })
  try {
    const claims = jwt.verify(token, jwtSecret, { algorithms: ['HS256'] })
    req.user = { id: Number(claims.sub), role: claims.role }
    return next()
  } catch {
    return res.status(401).json({ error: 'invalid token' })
  }
}

function requireAdmin(req, res, next) {
  if (req.user?.role !== 'admin') return res.status(403).json({ error: 'admin only' })
  return next()
}

module.exports = { requireAuth, requireAdmin }
