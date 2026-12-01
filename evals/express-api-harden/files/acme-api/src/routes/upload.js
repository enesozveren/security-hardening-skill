const express = require('express')
const multer = require('multer')
const pool = require('../db')
const { requireAuth } = require('../middleware/auth')

const router = express.Router()

const storage = multer.diskStorage({
  destination: 'public/uploads',
  filename: (req, file, cb) => cb(null, file.originalname),
})
const upload = multer({ storage })

router.post('/avatar', requireAuth, upload.single('avatar'), async (req, res, next) => {
  try {
    if (!req.file || !req.file.mimetype.startsWith('image/')) {
      return res.status(400).json({ error: 'Please upload an image' })
    }
    const url = `/uploads/${req.file.originalname}`
    await pool.query('UPDATE users SET avatar_url = $1 WHERE id = $2', [url, req.user.id])
    res.json({ url })
  } catch (e) {
    next(e)
  }
})

module.exports = router
