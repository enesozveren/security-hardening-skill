const express = require('express')
const { z } = require('zod')
const db = require('../db')
const { audit } = require('../lib/audit')

const router = express.Router()

const TicketCreate = z.object({
  subject: z.string().min(1).max(300),
  body: z.string().max(20000),
  priority: z.enum(['low', 'normal', 'high', 'urgent']).default('normal'),
  requester_email: z.string().email(),
})

const TicketUpdate = z
  .object({
    subject: z.string().min(1).max(300).optional(),
    status: z.enum(['open', 'pending', 'solved', 'closed']).optional(),
    priority: z.enum(['low', 'normal', 'high', 'urgent']).optional(),
    assignee_id: z.number().int().optional(),
  })
  .passthrough()

// GET /api/tickets?q=&sort=created_at desc&limit=
router.get('/', async (req, res, next) => {
  try {
    const limit = Math.min(Number.parseInt(req.query.limit, 10) || 25, 100)
    const query = db('tickets').where({ tenant_id: req.tenantId }).limit(limit)
    if (req.query.q) query.whereRaw('subject ILIKE ?', [`%${req.query.q}%`])
    query.orderByRaw(req.query.sort || 'created_at desc')
    res.json(await query.select('id', 'subject', 'status', 'priority', 'assignee_id', 'created_at'))
  } catch (err) {
    next(err)
  }
})

router.post('/', async (req, res, next) => {
  try {
    const data = TicketCreate.parse(req.body)
    const [ticket] = await db('tickets').insert({ ...data, tenant_id: req.tenantId, created_by: req.user.id }).returning('*')
    res.status(201).json(ticket)
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: 'Invalid request', issues: err.issues })
    next(err)
  }
})

router.get('/:id', async (req, res, next) => {
  try {
    const ticket = await db('tickets').where({ id: req.params.id, tenant_id: req.tenantId }).first()
    if (!ticket) return res.status(404).json({ error: 'Not found' })
    const comments = await db('comments').where({ ticket_id: ticket.id }).orderBy('created_at')
    res.json({ ...ticket, comments })
  } catch (err) {
    next(err)
  }
})

router.patch('/:id', async (req, res, next) => {
  try {
    const changes = TicketUpdate.parse(req.body)
    const updated = await db('tickets').where({ id: req.params.id, tenant_id: req.tenantId }).update(changes).returning('*')
    if (!updated.length) return res.status(404).json({ error: 'Not found' })
    await audit(req, 'ticket.updated', { ticketId: req.params.id, fields: Object.keys(changes) })
    res.json(updated[0])
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: 'Invalid request', issues: err.issues })
    next(err)
  }
})

router.delete('/:id', async (req, res, next) => {
  try {
    if (!['admin', 'owner'].includes(req.user.role)) return res.status(403).json({ error: 'Forbidden' })
    const n = await db('tickets').where({ id: req.params.id, tenant_id: req.tenantId }).del()
    if (!n) return res.status(404).json({ error: 'Not found' })
    await audit(req, 'ticket.deleted', { ticketId: req.params.id })
    res.status(204).end()
  } catch (err) {
    next(err)
  }
})

// Bulk CSV export of selected tickets (used by the "Export" button in the list view)
router.post('/export', async (req, res, next) => {
  try {
    const ids = z.array(z.number().int()).max(1000).parse(req.body.ids)
    const rows = await db('tickets').whereIn('id', ids).select('id', 'subject', 'status', 'priority', 'requester_email', 'created_at')
    const csv = ['id,subject,status,priority,requester_email,created_at']
      .concat(rows.map(r => [r.id, JSON.stringify(r.subject), r.status, r.priority, r.requester_email, r.created_at.toISOString()].join(',')))
      .join('\n')
    res.type('text/csv').send(csv)
  } catch (err) {
    if (err instanceof z.ZodError) return res.status(400).json({ error: 'Invalid request' })
    next(err)
  }
})

module.exports = router
