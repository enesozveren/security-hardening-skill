const express = require('express')
const { port } = require('./config')
const { requireAuth, requireAdmin } = require('./middleware/auth')

const app = express()
app.disable('x-powered-by')
app.use(express.json({ limit: '100kb' }))

app.get('/api/health', (req, res) => res.json({ ok: true }))
app.use('/api/auth', require('./routes/auth'))
app.use('/api/export', require('./routes/export'))

// Everything below requires a valid token.
app.use('/api', requireAuth)
app.use('/api/notes', require('./routes/notes'))
app.use('/api/me', require('./routes/me'))
app.use('/api/admin', requireAdmin, require('./routes/admin'))

app.use((err, req, res, next) => {
  console.error(err)
  if (res.headersSent) return next(err)
  res.status(500).json({ error: 'internal error' })
})

process.on('unhandledRejection', (e) => console.error('unhandled rejection', e))

app.listen(port, () => console.log(`notebox-api listening on ${port}`))
