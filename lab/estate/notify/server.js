const express = require('express')
const notes = require('./notes')

const app = express()
app.use('/v2/notifications', notes)
app.post('/notify/send', (req, res) => res.json({ ok: true }))
app.listen(8080)
