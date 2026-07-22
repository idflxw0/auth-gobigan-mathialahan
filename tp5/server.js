require('dotenv').config()

const express = require('express')
const helmet = require('helmet')
const cookieParser = require('cookie-parser')

const authRouter = require('./routes/auth')
const apiRouter = require('./routes/api')
const twoFactorRouter = require('./routes/twoFactor')
const oauthRouter = require('./routes/oauth')

const app = express()

app.use(helmet())

app.use(express.json())
app.use(express.urlencoded({ extended: true }))
app.use(cookieParser())
app.use(express.static('public'))

app.get('/', (req, res) => res.redirect('/index.html'))

app.use('/auth', authRouter)
app.use('/api', apiRouter)
app.use('/api/auth/2fa', twoFactorRouter)
app.use('/auth/oauth', oauthRouter)

const PORT = process.env.PORT || 3000
app.listen(PORT, () => {
  console.log(`Serveur démarré sur http://localhost:${PORT}/index.html`)
})
