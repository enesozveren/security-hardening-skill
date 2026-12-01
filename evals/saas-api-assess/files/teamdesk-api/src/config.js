function required(name, { minLength = 1 } = {}) {
  const value = process.env[name]
  if (!value || value.length < minLength) {
    throw new Error(`Missing or too short environment variable ${name}`)
  }
  return value
}

module.exports = {
  env: process.env.NODE_ENV || 'development',
  port: Number(process.env.PORT || 8080),
  databaseUrl: required('DATABASE_URL'),
  jwtSecret: required('JWT_SECRET', { minLength: 32 }),
  dataEncryptionKey: Buffer.from(required('DATA_ENCRYPTION_KEY'), 'base64'),
  stripeSecretKey: required('STRIPE_SECRET_KEY'),
  stripeWebhookSecret: required('STRIPE_WEBHOOK_SECRET'),
  appOrigin: process.env.APP_ORIGIN || 'https://app.teamdesk.io',
  storageDir: process.env.STORAGE_DIR || '/var/lib/teamdesk/storage',
}
