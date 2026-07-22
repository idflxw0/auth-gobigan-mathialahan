const express = require('express')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')
const crypto = require('crypto')
const db = require('../config/db')
const { checkJWT } = require('../middlewares/checkJWT')

const router = express.Router()

const failedAttempts = {}

const ACCESS_TOKEN_MAX_AGE_MS = 15 * 1000
const REFRESH_TOKEN_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000

const accessCookieOptions = {
  httpOnly: true,
  sameSite: 'strict',
  secure: process.env.NODE_ENV === 'production',
  maxAge: ACCESS_TOKEN_MAX_AGE_MS
}

const refreshCookieOptions = {
  httpOnly: true,
  sameSite: 'strict',
  secure: process.env.NODE_ENV === 'production',
  maxAge: REFRESH_TOKEN_MAX_AGE_MS
}

router.post('/register', async (req, res) => {
  const { password } = req.body
  const username = req.body.username?.trim()

  if (!password || password.length < 8) {
    res.status(400).json({ error: 'Le mot de passe doit contenir au moins 8 caractères.' })
    return
  }

  const hash = await bcrypt.hash(password, 10)

  try {
    const insert = db.prepare(
      'INSERT INTO users (username, password_hash) VALUES (?, ?)'
    )
    insert.run(username, hash)
    res.status(201).json({ message: 'Utilisateur créé avec succès !' })
  } catch (err) {
    // Nom d'utilisateur déjà utilisé (contrainte UNIQUE)
    res.status(409).json({ error: "Erreur : l'utilisateur existe déjà." })
  }
})

router.post('/login', async (req, res) => {
  const { username, password } = req.body

  const attempt = failedAttempts[username]
  if (attempt?.lockedUntil && Date.now() < attempt.lockedUntil) {
    res.status(401).json({ error: 'Trop de tentatives, réessayez dans 30 secondes.' })
    return
  }

  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username)

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    const current = failedAttempts[username] || { count: 0 }
    current.count++
    if (current.count >= 3) {
      current.lockedUntil = Date.now() + 30000
      current.count = 0
    }
    failedAttempts[username] = current

    res.status(401).json({ error: 'Identifiants invalides.' })
    return
  }

  // Authentification réussie : réinitialise le compteur
  delete failedAttempts[username]

  const accessToken = jwt.sign(
    { id: user.id, username: user.username, role: user.role, is2FAVerified: false },
    process.env.JWT_SECRET,
    { expiresIn: '15s' }
  )

  const refreshToken = crypto.randomBytes(64).toString('hex')
  const expiresAt = Date.now() + REFRESH_TOKEN_MAX_AGE_MS
  db.prepare(
    'INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)'
  ).run(refreshToken, user.id, expiresAt)

  res.cookie('token', accessToken, accessCookieOptions)
  res.cookie('refreshToken', refreshToken, refreshCookieOptions)
  res.json({ message: 'Connexion réussie.' })
})

router.post('/logout', (req, res) => {
  const refreshTokenValue = req.cookies.refreshToken
  if (refreshTokenValue) {
    db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshTokenValue)
  }

  res.clearCookie('token', accessCookieOptions)
  res.clearCookie('refreshToken', refreshCookieOptions)
  res.json({ message: 'Déconnecté.' })
})

// Challenge 2 : deuxième facteur avant d'obtenir un JWT avec is2FAVerified: true
router.post('/verify-2fa', checkJWT, (req, res) => {
  const { code } = req.body

  if (code !== process.env.TWO_FA_CODE) {
    res.status(401).json({ error: 'Code de vérification invalide.' })
    return
  }

  const refreshTokenValue = req.cookies.refreshToken
  if (refreshTokenValue) {
    db.prepare('UPDATE refresh_tokens SET two_fa_verified = 1 WHERE token = ?').run(refreshTokenValue)
  }

  const accessToken = jwt.sign(
    { id: req.user.id, username: req.user.username, role: req.user.role, is2FAVerified: true },
    process.env.JWT_SECRET,
    { expiresIn: '15s' }
  )

  res.cookie('token', accessToken, accessCookieOptions)
  res.json({ message: 'Double authentification validée.' })
})

module.exports = router
