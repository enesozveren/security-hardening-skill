const express = require('express')
const { marked } = require('marked')
const db = require('../db')

const router = express.Router()

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
}

async function tenantFromHost(req) {
  const sub = req.hostname.split('.')[0]
  return db('tenants').where({ subdomain: sub }).first()
}

// Public help center article, rendered server-side on https://<tenant>.teamdesk.io
router.get('/articles/:slug', async (req, res, next) => {
  try {
    const tenant = await tenantFromHost(req)
    if (!tenant) return res.status(404).send('Not found')
    const article = await db('articles').where({ tenant_id: tenant.id, slug: req.params.slug, published: true }).first()
    if (!article) return res.status(404).send('Not found')
    res.type('html').send(`<!doctype html>
<html>
  <head><title>${escapeHtml(article.title)} · ${escapeHtml(tenant.name)}</title></head>
  <body>
    <h1>${escapeHtml(article.title)}</h1>
    <article>${marked.parse(article.body_markdown)}</article>
  </body>
</html>`)
  } catch (err) {
    next(err)
  }
})

// After login on a tenant portal we send the visitor back where they came from.
router.get('/continue', (req, res) => {
  const to = String(req.query.to || '/')
  if (!to.startsWith('/')) return res.redirect('/')
  res.redirect(to)
})

module.exports = router
