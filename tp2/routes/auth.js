const express = require('express')
const bcrypt = require('bcrypt')
const path = require('path')
const db = require('../config/db')

const router = express.Router()

// Compteur en mémoire des tentatives échouées, par nom d'utilisateur
const failedAttempts = {}

router.get('/login', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'views', 'login.html'))
})

router.get('/register', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'views', 'register.html'))
})

router.post('/login', async (req, res, next) => {
  const { username, password } = req.body

  const attempt = failedAttempts[username]
  if (attempt?.lockedUntil && Date.now() < attempt.lockedUntil) {
    res.status(401).send('Trop de tentatives, réessayez dans 30 secondes.')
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

    res.status(401).send('Identifiants invalides.')
    return
  }

  // Authentification réussie : réinitialise le compteur
  delete failedAttempts[username]

  // Régénère l'ID de session pour éviter la fixation de session
  req.session.regenerate((err) => {
    if (err) return next(err)

    req.session.user = { id: user.id, username: user.username, role: user.role }

    req.session.save((err) => {
      if (err) return next(err)
      res.redirect('/bat-computer')
    })
  })
})

router.post('/register', async (req, res) => {
  const { password } = req.body
  const username = req.body.username?.trim()

  if (!password || password.length < 8) {
    res.status(400).send('Le mot de passe doit contenir au moins 8 caractères.')
    return
  }

  const hash = await bcrypt.hash(password, 10)

  try {
    const insert = db.prepare(
      'INSERT INTO users (username, password_hash) VALUES (?, ?)'
    )
    insert.run(username, hash)
    res.status(201).send('Utilisateur créé avec succès !')
  } catch (err) {
    // Nom d'utilisateur déjà utilisé (contrainte UNIQUE)
    res.status(409).send("Erreur : l'utilisateur existe déjà.")
  }
})

router.get('/logout', (req, res, next) => {
  req.session.destroy((err) => {
    if (err) return next(err)
    res.clearCookie('bat_identity')
    res.redirect('/auth/login')
  })
})

module.exports = router
