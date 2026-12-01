const app = require('./app')
const config = require('./config')
const { logger } = require('./lib/logger')

const server = app.listen(config.port, () => logger.info({ port: config.port }, 'teamdesk-api listening'))
server.headersTimeout = 65_000
server.requestTimeout = 30_000
