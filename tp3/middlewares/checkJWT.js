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

function require2FA(req, res, next) {
  if (!req.user?.is2FAVerified) {
    return res.status(403).json({ error: 'Double authentification requise.' })
  }
  next()
}

module.exports = { checkJWT, require2FA }
