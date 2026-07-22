const express = require('express')
const bcrypt = require('bcrypt')
const db = require('../config/db')

const router = express.Router()

const failedAttempts = {}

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

// Étape 6 : Zéro-Confiance — le mot de passe seul ne délivre plus jamais de jeton.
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

  // Authentification (1er facteur) réussie : réinitialise le compteur
  delete failedAttempts[username]

  if (!user.two_factor_enabled) {
    res.status(403).json({
      error: "La double authentification n'est pas activée sur ce compte. Activez-la avant de vous connecter."
    })
    return
  }

  // Aucun jeton distribué à ce stade : le 2e facteur reste à fournir via /api/verify-2fa
  res.json({
    requires2FA: true,
    message: 'Étape 1 validée. Veuillez fournir votre code TOTP.',
    username: user.username
  })
})

router.post('/logout', (req, res) => {
  const refreshTokenValue = req.cookies.refreshToken
  if (refreshTokenValue) {
    db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshTokenValue)
  }

  res.clearCookie('token', { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production' })
  res.clearCookie('refreshToken', { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production' })
  res.json({ message: 'Déconnecté.' })
})

module.exports = router
