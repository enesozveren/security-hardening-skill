const { Pool } = require('pg')
const { databaseUrl } = require('./config')

const pool = new Pool({ connectionString: databaseUrl })

// Columns that update() may write, per table. Keys are checked against this list,
// so a field name never reaches the SQL text unless it is a real column.
const COLUMNS = {
  users: ['email', 'display_name', 'bio', 'role', 'updated_at'],
  notes: ['title', 'body', 'updated_at'],
}

async function query(text, params = []) {
  const { rows } = await pool.query(text, params)
  return rows
}

async function one(text, params = []) {
  const rows = await query(text, params)
  return rows[0] || null
}

async function update(table, id, fields) {
  const allowed = COLUMNS[table]
  if (!allowed) throw new Error(`update: unknown table ${table}`)
  const keys = Object.keys(fields).filter((k) => allowed.includes(k))
  if (!keys.length) return null
  const sets = keys.map((k, i) => `${k} = $${i + 1}`).join(', ')
  const values = keys.map((k) => fields[k])
  return one(`UPDATE ${table} SET ${sets} WHERE id = $${keys.length + 1} RETURNING id`, [...values, id])
}

module.exports = { query, one, update }
