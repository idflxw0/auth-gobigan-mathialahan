function isAuthenticated(req, res, next) {

  res.set('Cache-Control', 'no-store')

  if (!req.session.user) {
    return res.redirect(401, '/auth/login')
  }

  next()
}

module.exports = { isAuthenticated }
