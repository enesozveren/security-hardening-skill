const db = require('../db')
const { logger } = require('./logger')

async function audit(req, action, details = {}) {
  try {
    await db('audit_log').insert({
      tenant_id: req.tenantId || null,
      actor_id: (req.user && req.user.id) || null,
      action,
      details: JSON.stringify(details),
      ip: req.ip,
      created_at: new Date(),
    })
  } catch (err) {
    logger.error({ err, action }, 'audit write failed')
  }
}

module.exports = { audit }
