require('dotenv').config()

const express = require('express')
const cookieParser = require('cookie-parser')

const authRouter = require('./routes/auth')
const apiRouter = require('./routes/api')

const app = express()

app.use(express.json())
app.use(express.urlencoded({ extended: true }))
app.use(cookieParser())
app.use(express.static('public'))

app.get('/', (req, res) => res.redirect('/login.html'))

app.use('/auth', authRouter)
app.use('/api', apiRouter)

const PORT = process.env.PORT || 3000
app.listen(PORT, () => {
  console.log(`Serveur démarré sur http://localhost:${PORT}/login.html`)
})
