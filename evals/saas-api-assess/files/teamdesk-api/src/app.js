const express = require('express')
const helmet = require('helmet')
const cors = require('cors')
const cookieParser = require('cookie-parser')
const config = require('./config')
const { requestLogger, logger } = require('./lib/logger')
const { requireAuth } = require('./middleware/auth')
const { apiLimiter } = require('./middleware/rateLimit')

const app = express()
app.set('trust proxy', true)
app.disable('x-powered-by')

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'", 'https://cdn.teamdesk.io'],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:', 'https:'],
        frameAncestors: ["'none'"],
      },
    },
  })
)

const allowedOrigin = /teamdesk\.io$/
app.use(
  cors({
    origin(origin, callback) {
      if (!origin) return callback(null, true)
      callback(null, allowedOrigin.test(origin))
    },
    credentials: true,
  })
)

// Stripe needs the raw body for signature verification, so webhooks come before express.json().
app.use('/api/webhooks', require('./routes/webhooks'))

app.use(express.json({ limit: '1mb' }))
app.use(cookieParser())
app.use(requestLogger)

app.get('/healthz', (req, res) => res.json({ ok: true }))

app.use('/api/public', require('./routes/public'))
app.use('/api/auth', require('./routes/auth'))

app.use('/api', apiLimiter)
app.use('/api/admin', require('./routes/admin'))

app.use('/api', requireAuth)
app.use('/api/tickets', require('./routes/tickets'))
app.use('/api/attachments', require('./routes/attachments'))
app.use('/api/users', require('./routes/users'))
app.use('/api/integrations', require('./routes/integrations'))

app.use((req, res) => res.status(404).json({ error: 'Not found' }))

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  logger.error({ err, path: req.path }, 'unhandled error')
  const body = { error: 'Internal server error' }
  if (config.env !== 'production') body.detail = err.message
  res.status(err.status || 500).json(body)
})

module.exports = app
