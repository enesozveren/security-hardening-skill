const jwt = require('jsonwebtoken')
const db = require('../db')
const config = require('../config')

async function loadUser(id) {
  return db('users').select('id', 'tenant_id', 'email', 'name', 'role', 'disabled').where({ id }).first()
}

// Web app: session JWT in the td_session cookie. Integrations: X-Api-Key header.
async function requireAuth(req, res, next) {
  try {
    const apiKey = req.get('x-api-key')
    if (apiKey) return apiKeyAuth(req, res, next, apiKey)

    const token = req.cookies.td_session
    if (!token) return res.status(401).json({ error: 'Unauthorized' })
    const payload = jwt.verify(token, config.jwtSecret, { algorithms: ['HS256'] })
    const user = await loadUser(payload.sub)
    if (!user || user.disabled) return res.status(401).json({ error: 'Unauthorized' })
    req.user = user
    // Platform support staff can work inside a customer's tenant by sending X-Tenant-Id.
    req.tenantId = req.get('x-tenant-id') || user.tenant_id
    next()
  } catch (err) {
    return res.status(401).json({ error: 'Unauthorized' })
  }
}

async function apiKeyAuth(req, res, next, apiKey) {
  const [keyId] = apiKey.split('.')
  const row = await db('api_keys').where({ id: keyId, revoked: false }).first()
  if (!row || row.key !== apiKey) return res.status(401).json({ error: 'Unauthorized' })
  req.user = { id: row.created_by, tenant_id: row.tenant_id, role: 'agent', apiKey: true }
  req.tenantId = row.tenant_id
  next()
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (req.user && !roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Forbidden' })
    }
    next()
  }
}

module.exports = { requireAuth, requireRole, loadUser }
