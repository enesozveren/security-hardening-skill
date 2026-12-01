const express = require('express')
const cors = require('cors')
const cookieParser = require('cookie-parser')
const config = require('./config')

const authRoutes = require('./routes/auth')
const orderRoutes = require('./routes/orders')
const adminRoutes = require('./routes/admin')
const profileRoutes = require('./routes/profile')
const uploadRoutes = require('./routes/upload')

const app = express()

app.use(cors({ origin: true, credentials: true }))
app.use(express.json())
app.use(cookieParser())
app.use(express.static('public'))

app.get('/health', (req, res) => res.json({ ok: true }))

app.use('/auth', authRoutes)
app.use('/orders', orderRoutes)
app.use('/admin', adminRoutes)
app.use('/profile', profileRoutes)
app.use('/uploads', uploadRoutes)

app.use((err, req, res, next) => {
  console.error(err)
  res.status(500).json({ error: err.message, stack: err.stack })
})

app.listen(config.port, () => console.log(`acme-api listening on ${config.port}`))
