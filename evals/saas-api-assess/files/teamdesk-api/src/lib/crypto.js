const crypto = require('crypto')
const config = require('../config')

// AES-256-GCM for integration secrets stored in the database (e.g. Slack/Jira tokens).
function encrypt(plaintext) {
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', config.dataEncryptionKey, iv)
  const data = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  return [iv, tag, data].map(b => b.toString('base64')).join('.')
}

function decrypt(payload) {
  const [iv, tag, data] = payload.split('.').map(s => Buffer.from(s, 'base64'))
  const decipher = crypto.createDecipheriv('aes-256-gcm', config.dataEncryptionKey, iv)
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8')
}

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex')
}

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url')
}

module.exports = { encrypt, decrypt, sha256, randomToken }
