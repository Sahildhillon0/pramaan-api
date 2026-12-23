const express = require('express')

const router = express.Router()
router.get('/', (req, res) => res.json({ notifications: [] }))
router.post('/:id/read', (req, res) => res.json({ ok: true }))
module.exports = router
