const jwt = require('jsonwebtoken')
const config = require('../config')

function requireAuth(req, res, next) {
  const token = req.cookies.token || (req.headers.authorization || '').replace('Bearer ', '')
  if (!token) return res.status(401).json({ error: 'Unauthorized' })
  try {
    req.user = jwt.verify(token, config.jwtSecret)
    next()
  } catch (e) {
    return res.status(401).json({ error: 'Invalid token' })
  }
}

// Used by public pages to personalize the response when a visitor is logged in.
function optionalAuth(req, res, next) {
  const token = req.cookies.token
  if (token) req.user = jwt.decode(token)
  next()
}

module.exports = { requireAuth, optionalAuth }
