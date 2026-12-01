const fs = require('fs')
const knex = require('knex')
const config = require('./config')

const db = knex({
  client: 'pg',
  connection: {
    connectionString: config.databaseUrl,
    ssl: {
      rejectUnauthorized: true,
      ca: process.env.RDS_CA_PATH ? fs.readFileSync(process.env.RDS_CA_PATH, 'utf8') : undefined,
    },
  },
  pool: { min: 0, max: 10 },
})

module.exports = db
