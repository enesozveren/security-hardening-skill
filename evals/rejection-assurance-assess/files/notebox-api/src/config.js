// Fail closed: the service does not start without its secrets.
function required(name) {
  const v = process.env[name]
  if (!v) throw new Error(`missing required environment variable ${name}`)
  return v
}

const jwtSecret = required('JWT_SECRET')
if (jwtSecret.length < 32) throw new Error('JWT_SECRET must be at least 32 characters')

module.exports = {
  port: Number(process.env.PORT || 8080),
  databaseUrl: required('DATABASE_URL'),
  jwtSecret,
}
