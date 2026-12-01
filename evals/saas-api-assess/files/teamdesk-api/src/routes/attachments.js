const express = require('express')
const path = require('path')
const fs = require('fs/promises')
const crypto = require('crypto')
const multer = require('multer')
const FileType = require('file-type')
const db = require('../db')
const config = require('../config')

const router = express.Router()

const ALLOWED = new Map([
  ['image/png', 'png'],
  ['image/jpeg', 'jpg'],
  ['application/pdf', 'pdf'],
  ['text/plain', 'txt'],
])

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024, files: 1 } })

router.post('/', upload.single('file'), async (req, res, next) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'file is required' })
    const ticket = await db('tickets').where({ id: req.body.ticket_id, tenant_id: req.tenantId }).first()
    if (!ticket) return res.status(404).json({ error: 'Ticket not found' })

    const detected = await FileType.fromBuffer(req.file.buffer)
    const mime = detected ? detected.mime : 'text/plain'
    if (!ALLOWED.has(mime)) return res.status(415).json({ error: 'Unsupported file type' })

    const storedName = `${crypto.randomUUID()}.${ALLOWED.get(mime)}`
    await fs.writeFile(path.join(config.storageDir, storedName), req.file.buffer, { flag: 'wx' })
    const [row] = await db('attachments')
      .insert({ ticket_id: ticket.id, tenant_id: req.tenantId, stored_name: storedName, original_name: req.file.originalname.slice(0, 200), mime, size: req.file.size })
      .returning(['id', 'original_name', 'mime', 'size'])
    res.status(201).json(row)
  } catch (err) {
    next(err)
  }
})

router.get('/:id', async (req, res, next) => {
  try {
    const att = await db('attachments').where({ id: req.params.id }).first()
    if (!att) return res.status(404).json({ error: 'Not found' })
    res.setHeader('Content-Type', att.mime)
    res.setHeader('Content-Disposition', `inline; filename="${encodeURIComponent(att.original_name)}"`)
    res.sendFile(path.join(config.storageDir, att.stored_name))
  } catch (err) {
    next(err)
  }
})

module.exports = router
