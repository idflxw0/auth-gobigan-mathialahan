require('dotenv').config()

const express = require('express')
const jwt = require('jsonwebtoken')

const app = express()

function checkBearerToken(req, res, next) {
  const authHeader = req.headers.authorization
  if (!authHeader?.startsWith('Bearer ')) {
    res.status(401).json({ error: 'En-tête Authorization: Bearer <token> manquant.' })
    return
  }

  const token = authHeader.slice('Bearer '.length)

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET)
    next()
  } catch (err) {
    res.status(401).json({ error: 'Jeton invalide ou expiré.' })
  }
}

app.get('/api/missions', checkBearerToken, (req, res) => {
  res.json([
    { id: 1, title: 'Neutraliser le Joker à Ace Chemicals', status: 'EN COURS' },
    { id: 2, title: "Récupérer l'antidote de Poison Ivy", status: 'PLANIFIÉE' },
    { id: 3, title: 'Surveiller Arkham Asylum', status: 'TERMINÉE' }
  ])
})

const PORT = process.env.PORT || 5000
app.listen(PORT, () => {
  console.log(`Serveur de ressources démarré sur http://localhost:${PORT}`)
})
