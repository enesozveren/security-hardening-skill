const express = require('express');
const { Pool } = require('pg');

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const app = express();
app.use(express.json());

app.get('/healthz', (_req, res) => res.json({ ok: true }));

// Jobs assigned to the authenticated technician (auth middleware sets req.techId).
app.get('/v1/jobs', async (req, res) => {
  const { rows } = await pool.query('SELECT id, customer, address, status FROM jobs WHERE assigned_to = $1', [req.techId]);
  res.json(rows);
});

app.listen(8080);
