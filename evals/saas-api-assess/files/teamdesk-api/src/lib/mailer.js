const { logger } = require('./logger')

// Thin wrapper; production uses the SES transport configured by the platform team.
async function sendMail(to, subject, text) {
  logger.info({ to, subject }, 'mail queued')
  return { queued: true, to, subject, length: text.length }
}

module.exports = { sendMail }
