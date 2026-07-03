const express = require('express')
const fs = require('fs')
const path = require('path')
const { isAuthenticated } = require('../middlewares/authCheck')

const router = express.Router()

// Sert le Bat-Ordinateur, personnalisé avec l'agent stocké en session
router.get('/bat-computer', isAuthenticated, (req, res) => {
  const template = fs.readFileSync(
    path.join(__dirname, '..', 'views', 'bat-computer.html'),
    'utf-8'
  )
  const html = template.replace('{{username}}', req.session.user.username)
  res.send(html)
})

// Renvoie l'arsenal de gadgets de Batman
router.get('/api/secrets', isAuthenticated, (req, res) => {
  res.json([
    { name: 'Batarang', desc: 'Arme de jet', icon: 'fa-shuriken' },
    { name: 'Grappin', desc: "Corde d'ascension rapide", icon: 'fa-link' },
    { name: 'Batmobile', desc: 'Véhicule blindé', icon: 'fa-car' }
  ])
})

module.exports = router
