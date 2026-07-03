function isAuthenticated(req, res, next) {
  if (!req.session.user) {
    return res.redirect(401, '/auth/login')
  }

  next()
}

module.exports = { isAuthenticated }
