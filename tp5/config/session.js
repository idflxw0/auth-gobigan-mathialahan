const jwt = require('jsonwebtoken')
const crypto = require('crypto')
const db = require('./db')
const { getScopesForRole } = require('./scopes')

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

module.exports = { issueSession, accessCookieOptions, refreshCookieOptions, ACCESS_TOKEN_MAX_AGE_MS, REFRESH_TOKEN_MAX_AGE_MS }
