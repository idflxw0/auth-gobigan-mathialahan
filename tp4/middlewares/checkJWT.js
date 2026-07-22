const jwt = require('jsonwebtoken')

function checkJWT(req, res, next) {
  res.set('Cache-Control', 'no-store')

  let token = req.cookies?.token
  const authHeader = req.headers.authorization
  if (!token && authHeader?.startsWith('Bearer ')) {
    token = authHeader.slice('Bearer '.length)
  }

  if (!token) {
    return res.status(401).json({ error: 'Non authentifié.' })
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET)
    next()
  } catch (err) {
    return res.status(401).json({ error: 'Jeton invalide ou expiré.' })
  }
}

// Challenge 2 : autorisation fine par scopes (façon OAuth2), distincte de
// l'authentification. Un JWT valide ne suffit plus, il faut le bon droit.
function checkScope(requiredScope) {
  return (req, res, next) => {
    if (!req.user?.scopes?.includes(requiredScope)) {
      return res.status(403).json({ error: `Scope manquant : ${requiredScope}` })
    }
    next()
  }
}

module.exports = { checkJWT, checkScope }
