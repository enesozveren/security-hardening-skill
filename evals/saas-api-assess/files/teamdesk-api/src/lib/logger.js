const pino = require('pino')

const logger = pino({
  level: process.env.LOG_LEVEL || 'info',
  redact: {
    paths: ['req.headers.authorization', 'req.headers["x-api-key"]', '*.password', '*.token'],
    censor: '[redacted]',
  },
})

function requestLogger(req, res, next) {
  const started = Date.now()
  res.on('finish', () => {
    logger.info(
      {
        req: { method: req.method, url: req.originalUrl, ip: req.ip, headers: req.headers },
        status: res.statusCode,
        ms: Date.now() - started,
        tenantId: req.tenantId,
        userId: req.user && req.user.id,
      },
      'request'
    )
  })
  next()
}

module.exports = { logger, requestLogger }
