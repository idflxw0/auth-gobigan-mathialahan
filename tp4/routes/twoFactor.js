const express = require('express')
const bcrypt = require('bcrypt')
const qrcode = require('qrcode')
const { authenticator } = require('@otplib/preset-v11')
const db = require('../config/db')

const router = express.Router()

// Étape 4 : initialisation — protégée par le mot de passe (1er facteur), pas par un
// JWT. Un JWT ne peut pas exister tant que la 2FA n'est pas activée sur ce compte
// (voir Étape 6), donc l'enrôlement doit s'authentifier par lui-même.
router.post('/init', async (req, res) => {
  const { username, password } = req.body

  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username)

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    res.status(401).json({ error: 'Identifiants invalides.' })
    return
  }

  const secret = authenticator.generateSecret()
  const otpauthUrl = authenticator.keyuri(user.username, 'Batcave', secret)

  // Le secret est mémorisé en attente ; two_factor_enabled reste à 0 tant que
  // l'utilisateur n'a pas prouvé, via /confirm, que son authenticator est synchronisé.
  db.prepare('UPDATE users SET two_factor_secret = ? WHERE id = ?').run(secret, user.id)

  const qrCode = await qrcode.toDataURL(otpauthUrl)

  res.json({ qrCode, secret })
})

// Étape 5 : confirmation — l'utilisateur prouve que son authenticator génère bien
// les mêmes codes que le serveur avant que la 2FA ne devienne obligatoire.
router.post('/confirm', (req, res) => {
  const { username, code } = req.body

  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username)

  if (!user?.two_factor_secret) {
    res.status(401).json({ error: 'Aucun enrôlement 2FA en attente pour ce compte.' })
    return
  }

  const isValid = authenticator.verify({ token: code, secret: user.two_factor_secret })

  if (!isValid) {
    res.status(401).json({ error: 'Code TOTP invalide ou expiré.' })
    return
  }

  db.prepare('UPDATE users SET two_factor_enabled = 1 WHERE id = ?').run(user.id)

  res.json({ message: 'Double authentification activée avec succès.' })
})

module.exports = router
