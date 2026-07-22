require('dotenv').config()

const express = require('express')
const crypto = require('crypto')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')
const db = require('./config/db')

const app = express()
app.use(express.json())
app.use(express.urlencoded({ extended: true }))

const AUTH_CODE_TTL_MS = 60 * 1000

function loginPage({ client_id, redirect_uri, response_type, scope, state, code_challenge, code_challenge_method, error }) {
  return `<!DOCTYPE html>
<html lang="fr">
<head><meta charset="UTF-8" /><title>Bat-Auth - Connexion</title></head>
<body>
  <h1>Bat-Auth</h1>
  <p>L'application <strong>${client_id}</strong> demande l'accès à votre profil Bat-Auth (scope: ${scope}).</p>
  ${error ? `<p style="color:red">${error}</p>` : ''}
  <form method="POST" action="/authorize">
    <input type="hidden" name="client_id" value="${client_id}" />
    <input type="hidden" name="redirect_uri" value="${redirect_uri}" />
    <input type="hidden" name="response_type" value="${response_type}" />
    <input type="hidden" name="scope" value="${scope}" />
    <input type="hidden" name="state" value="${state}" />
    <input type="hidden" name="code_challenge" value="${code_challenge}" />
    <input type="hidden" name="code_challenge_method" value="${code_challenge_method}" />
    <label for="email">Email</label>
    <input type="email" id="email" name="email" required />
    <label for="password">Mot de passe</label>
    <input type="password" id="password" name="password" required />
    <button type="submit" name="action" value="allow">Autoriser</button>
    <button type="submit" name="action" value="deny">Annuler</button>
  </form>
</body>
</html>`
}

app.get('/authorize', (req, res) => {
  const { client_id, redirect_uri, response_type, scope, state, code_challenge, code_challenge_method } = req.query

  if (client_id !== process.env.CLIENT_ID || redirect_uri !== process.env.CLIENT_REDIRECT_URI) {
    res.status(400).send('client_id ou redirect_uri inconnu.')
    return
  }

  if (response_type !== 'code' || !code_challenge || code_challenge_method !== 'S256') {
    res.status(400).send('Requête PKCE invalide.')
    return
  }

  res.send(loginPage({ client_id, redirect_uri, response_type, scope, state, code_challenge, code_challenge_method }))
})

app.post('/authorize', async (req, res) => {
  const { client_id, redirect_uri, state, code_challenge, code_challenge_method, response_type, scope, email, password, action } = req.body

  if (client_id !== process.env.CLIENT_ID || redirect_uri !== process.env.CLIENT_REDIRECT_URI) {
    res.status(400).send('client_id ou redirect_uri inconnu.')
    return
  }

  if (action === 'deny') {
    res.redirect(`${redirect_uri}?error=access_denied&state=${encodeURIComponent(state)}`)
    return
  }

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email)
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    res.send(loginPage({
      client_id, redirect_uri, response_type, scope, state, code_challenge, code_challenge_method,
      error: 'Identifiants invalides.'
    }))
    return
  }

  const code = crypto.randomBytes(32).toString('base64url')
  db.prepare(`
    INSERT INTO authorization_codes (code, client_id, redirect_uri, user_id, code_challenge, expires_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(code, client_id, redirect_uri, user.id, code_challenge, Date.now() + AUTH_CODE_TTL_MS)

  res.redirect(`${redirect_uri}?code=${code}&state=${encodeURIComponent(state)}`)
})

app.post('/token', (req, res) => {
  const { client_id, client_secret, code, redirect_uri, grant_type, code_verifier } = req.body

  if (grant_type !== 'authorization_code') {
    res.status(400).json({ error: 'unsupported_grant_type' })
    return
  }

  if (client_id !== process.env.CLIENT_ID || client_secret !== process.env.CLIENT_SECRET) {
    res.status(401).json({ error: 'invalid_client' })
    return
  }

  const authCode = db.prepare('SELECT * FROM authorization_codes WHERE code = ?').get(code)

  if (!authCode || authCode.used || authCode.redirect_uri !== redirect_uri || authCode.expires_at < Date.now()) {
    res.status(400).json({ error: 'invalid_grant' })
    return
  }

  const expectedChallenge = crypto.createHash('sha256').update(code_verifier || '').digest('base64url')
  if (expectedChallenge !== authCode.code_challenge) {
    res.status(400).json({ error: 'invalid_grant', error_description: 'code_verifier ne correspond pas au code_challenge.' })
    return
  }

  db.prepare('UPDATE authorization_codes SET used = 1 WHERE code = ?').run(code)

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(authCode.user_id)

  const accessToken = jwt.sign(
    { sub: user.id, email: user.email, username: user.email },
    process.env.JWT_SECRET,
    { expiresIn: '15m' }
  )

  res.json({ access_token: accessToken, token_type: 'Bearer', expires_in: 900 })
})

app.post('/register', async (req, res) => {
  const { email, password } = req.body
  if (!email || !password) {
    res.status(400).json({ error: 'email et password requis.' })
    return
  }
  try {
    const hash = await bcrypt.hash(password, 10)
    db.prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)').run(email, hash)
    res.status(201).json({ message: 'Utilisateur Bat-Auth créé.' })
  } catch (err) {
    res.status(409).json({ error: 'Cet email est déjà enregistré.' })
  }
})

const PORT = process.env.PORT || 4000
app.listen(PORT, () => {
  console.log(`Bat-Auth (serveur d'autorisation) démarré sur http://localhost:${PORT}`)
})
