const express = require('express')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')
const crypto = require('crypto')
const { authenticator } = require('@otplib/preset-v11')
const db = require('../config/db')
const { checkJWT, checkScope } = require('../middlewares/checkJWT')
const { getScopesForRole } = require('../config/scopes')

const router = express.Router()

const ACCESS_TOKEN_MAX_AGE_MS = 15 * 60 * 1000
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

const PASSWORD_POLICY = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,}$/

const failed2FAAttempts = {}

function issueSession(res, user) {
  const accessToken = jwt.sign(
    { id: user.id, username: user.username, role: user.role, scopes: getScopesForRole(user.role) },
    process.env.JWT_SECRET,
    { expiresIn: '15m' }
  )

  const refreshToken = crypto.randomBytes(64).toString('hex')
  const expiresAt = Date.now() + REFRESH_TOKEN_MAX_AGE_MS
  db.prepare(
    'INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)'
  ).run(refreshToken, user.id, expiresAt)

  res.cookie('token', accessToken, accessCookieOptions)
  res.cookie('refreshToken', refreshToken, refreshCookieOptions)
}

// Étape 7 : second verrou du protocole — le JWT n'est émis qu'après ce contrôle.
router.post('/verify-2fa', (req, res) => {
  const { username, code } = req.body

  const attempt = failed2FAAttempts[username]
  if (attempt?.lockedUntil && Date.now() < attempt.lockedUntil) {
    res.status(401).json({ error: 'Trop de tentatives, réessayez dans 30 secondes.' })
    return
  }

  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username)

  if (!user?.two_factor_enabled || !authenticator.verify({ token: code, secret: user.two_factor_secret })) {
    const current = failed2FAAttempts[username] || { count: 0 }
    current.count++
    if (current.count >= 3) {
      current.lockedUntil = Date.now() + 30000
      current.count = 0
    }
    failed2FAAttempts[username] = current

    res.status(401).json({ error: 'Code TOTP invalide.' })
    return
  }

  delete failed2FAAttempts[username]

  issueSession(res, user)
  res.json({ message: 'Connexion complète.' })
})

// Challenge 2 : la lecture du profil exige déjà un scope explicite
router.get('/user/me', checkJWT, checkScope('computers:read'), (req, res) => {
  res.json({ id: req.user.id, username: req.user.username, role: req.user.role, scopes: req.user.scopes })
})

// Renvoie l'arsenal de gadgets de Batman (Challenge 2 : nécessite le scope armory:weapons)
router.get('/secrets', checkJWT, checkScope('armory:weapons'), (req, res) => {
  res.json([
    { name: 'Batarang', desc: 'Arme de jet', icon: 'fa-shuriken' },
    { name: 'Grappin', desc: "Corde d'ascension rapide", icon: 'fa-link' },
    { name: 'Batmobile', desc: 'Véhicule blindé', icon: 'fa-car' }
  ])
})

// Challenge 2 : commande active de la Batmobile — privilège élevé
router.get('/batmobile/control', checkJWT, checkScope('batmobile:control'), (req, res) => {
  res.json({ message: 'Commandes de la Batmobile déverrouillées.', launchCode: 'BM-7743-ALFRED' })
})

// Challenge 2 : simple lecture de statut — privilège bas, accessible aux alliés
router.get('/batmobile/status', checkJWT, checkScope('batmobile:status'), (req, res) => {
  res.json({ status: 'En stationnement, Batcave niveau -3.', fuel: '92%' })
})

// Étape 2 + Challenge 1 : rafraîchissement de l'accessToken avec rotation et détection de vol
router.post('/auth/refresh', (req, res) => {
  const oldToken = req.cookies.refreshToken
  if (!oldToken) {
    res.status(401).json({ error: 'Refresh token manquant.' })
    return
  }

  const row = db.prepare('SELECT * FROM refresh_tokens WHERE token = ?').get(oldToken)

  if (!row) {
    res.status(401).json({ error: 'Refresh token inconnu.' })
    return
  }

  if (row.used) {
    // Le token a déjà servi une fois : un vol est en cours, on révoque tout.
    db.prepare('DELETE FROM refresh_tokens WHERE user_id = ?').run(row.user_id)
    res.clearCookie('token', accessCookieOptions)
    res.clearCookie('refreshToken', refreshCookieOptions)
    res.status(401).json({ error: 'Vol de jeton détecté. Toutes les sessions ont été révoquées.' })
    return
  }

  if (row.expires_at < Date.now()) {
    db.prepare('DELETE FROM refresh_tokens WHERE id = ?').run(row.id)
    res.status(401).json({ error: 'Refresh token expiré.' })
    return
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(row.user_id)
  if (!user) {
    res.status(401).json({ error: 'Utilisateur introuvable.' })
    return
  }

  db.prepare('UPDATE refresh_tokens SET used = 1 WHERE id = ?').run(row.id)

  const newRefreshToken = crypto.randomBytes(64).toString('hex')
  const expiresAt = Date.now() + REFRESH_TOKEN_MAX_AGE_MS
  db.prepare(
    'INSERT INTO refresh_tokens (token, user_id, expires_at, used) VALUES (?, ?, ?, 0)'
  ).run(newRefreshToken, user.id, expiresAt)

  const accessToken = jwt.sign(
    { id: user.id, username: user.username, role: user.role, scopes: getScopesForRole(user.role) },
    process.env.JWT_SECRET,
    { expiresIn: '15m' }
  )

  res.cookie('token', accessToken, accessCookieOptions)
  res.cookie('refreshToken', newRefreshToken, refreshCookieOptions)
  res.json({ message: 'Jeton rafraîchi.' })
})

// Étape 5 (héritée du TP3) : changement de mot de passe (double validation côté serveur)
router.post('/auth/change-password', checkJWT, async (req, res) => {
  const { oldPassword, newPassword } = req.body

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id)
  if (!user || !(await bcrypt.compare(oldPassword, user.password_hash))) {
    res.status(401).json({ error: 'Ancien mot de passe incorrect.' })
    return
  }

  if (!PASSWORD_POLICY.test(newPassword)) {
    res.status(400).json({
      error: 'Le nouveau mot de passe doit contenir au moins 12 caractères, une majuscule, une minuscule, un chiffre et un caractère spécial.'
    })
    return
  }

  const newHash = await bcrypt.hash(newPassword, 10)
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(newHash, user.id)

  res.json({ message: 'Mot de passe mis à jour.' })
})

module.exports = router
