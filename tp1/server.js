// Import des librairies et de la BDD
const express = require('express')
const bcrypt = require('bcrypt')
const db = require('./db')

// Créé du serveur Express
const app = express()
// Rend possible la lecture et l'écriture du JSON
app.use(express.json())
// Ouvre les fichiers frontend non protégés
app.use(express.static('public'))

// Lance le serveur en local, sur le port 3000
const PORT = 3000
app.listen(PORT, () => {
  console.log(`Serveur démarré sur http://localhost:${PORT}`)
})

// ...
app.post('/register', async (req, res) => {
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

// Compteur en mémoire des tentatives échouées, par nom d'utilisateur
const failedAttempts = {}

// Middleware d'authentification Basic Auth
async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization

  if (!authHeader || !authHeader.startsWith('Basic ')) {
    res.set('WWW-Authenticate', 'Basic realm="Batcave"')
    res.status(401).send('Authentification requise.')
    return
  }

  const base64Credentials = authHeader.split(' ')[1]
  const [username, password] = Buffer.from(base64Credentials, 'base64')
    .toString('utf-8')
    .split(':')

  const attempt = failedAttempts[username]
  if (attempt?.lockedUntil && Date.now() < attempt.lockedUntil) {
    res.status(401).send('Trop de tentatives, réessayez dans 30 secondes.')
    return
  }

  // Compare les identifiants saisis avec ceux stockés en base
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username)

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    const current = failedAttempts[username] || { count: 0 }
    current.count++
    if (current.count >= 3) {
      current.lockedUntil = Date.now() + 30000
      current.count = 0
    }
    failedAttempts[username] = current

    res.set('WWW-Authenticate', 'Basic realm="Batcave"')
    res.status(401).send('Identifiants invalides.')
    return
  }

  // Authentification réussie : réinitialise le compteur
  delete failedAttempts[username]

  // Seuls les administrateurs peuvent accéder aux routes protégées
  if (user.role !== 'ADMIN') {
    res.status(403).send('Accès refusé')
    return
  }

  // Journalise l'accès à une route protégée
  db.prepare('INSERT INTO logs (username, timestamp) VALUES (?, ?)').run(
    user.username,
    new Date().toISOString()
  )

  req.user = { id: user.id, username: user.username, role: user.role }
  next()
}

// Sert le Bat-Ordinateur, hors du dossier public
app.get('/bat-computer', requireAuth, (req, res) => {
  res.sendFile(`${__dirname}/private/bat-computer.html`)
})

// Renvoie l'arsenal de gadgets de Batman
app.get('/api/secrets', requireAuth, (req, res) => {
  res.json([
    { name: 'Batarang', desc: 'Arme de jet', icon: 'fa-shuriken' },
    { name: 'Grappin', desc: "Corde d'ascension rapide", icon: 'fa-link' },
    { name: 'Batmobile', desc: 'Véhicule blindé', icon: 'fa-car' }
  ])
})


app.get('/api/me', requireAuth, (req, res) => {
  res.json({
    id: req.user.id,
    username: req.user.username
  })
})

app.post('/api/reports', requireAuth, (req, res) => {
  const { content } = req.body

  const insert = db.prepare(
    'INSERT INTO reports (user_id, content) VALUES (?, ?)'
  )
  insert.run(req.user.id, content)
  res.status(201).send('Rapport enregistré avec succès !')
})

app.get('/logout', (req, res) => {
  res.set('WWW-Authenticate', 'Basic realm="Batcave"')
  res.status(401).send('Déconnexion réussie.')
})