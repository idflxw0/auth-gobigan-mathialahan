require('dotenv').config()

const express = require('express')
const helmet = require('helmet')
const cookieParser = require('cookie-parser')

const authRouter = require('./routes/auth')
const apiRouter = require('./routes/api')
const twoFactorRouter = require('./routes/twoFactor')

const app = express()

// Étape 1 : en-têtes de sécurité, en tout premier dans le cycle de requêtes.
app.use(helmet())

app.use(express.json())
app.use(express.urlencoded({ extended: true }))
app.use(cookieParser())
app.use(express.static('public'))

app.get('/', (req, res) => res.redirect('/login.html'))

app.use('/auth', authRouter)
app.use('/api', apiRouter)
app.use('/api/auth/2fa', twoFactorRouter)

const PORT = process.env.PORT || 3000
app.listen(PORT, () => {
  console.log(`Serveur démarré sur http://localhost:${PORT}/login.html`)
})
