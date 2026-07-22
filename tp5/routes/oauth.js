const express = require('express')
const crypto = require('crypto')
const db = require('../config/db')
const { PROVIDERS } = require('../config/oauthProviders')
const { issueSession } = require('../config/session')

const router = express.Router()

const pendingTransactions = new Map()
const TRANSACTION_TTL_MS = 10 * 60 * 1000

function pruneExpiredTransactions() {
  const now = Date.now()
  for (const [state, tx] of pendingTransactions) {
    if (now - tx.createdAt > TRANSACTION_TTL_MS) pendingTransactions.delete(state)
  }
}

function upsertOAuthUser(provider, profile) {
  const providerId = String(profile.id)

  const existing = db.prepare(
    'SELECT user_id FROM oauth_identities WHERE provider = ? AND provider_user_id = ?'
  ).get(provider, providerId)

  let userId = existing?.user_id

  if (!userId) {
    const baseUsername = profile.email || profile.name || `${provider}_${providerId}`
    let username = baseUsername
    let attempt = 0

    while (true) {
      try {
        const info = db.prepare('INSERT INTO users (username, password_hash) VALUES (?, NULL)').run(username)
        userId = info.lastInsertRowid
        break
      } catch (err) {
        attempt++
        username = `${baseUsername}_${attempt}`
      }
    }
  }

  db.prepare(`
    INSERT INTO oauth_identities (provider, provider_user_id, user_id, email)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(provider, provider_user_id) DO UPDATE SET email = excluded.email
  `).run(provider, providerId, userId, profile.email)

  return db.prepare('SELECT * FROM users WHERE id = ?').get(userId)
}

router.get('/:provider/start', (req, res) => {
  const provider = PROVIDERS[req.params.provider]
  if (!provider) {
    res.status(404).send('Fournisseur inconnu.')
    return
  }

  pruneExpiredTransactions()

  const state = crypto.randomBytes(16).toString('hex')
  const codeVerifier = crypto.randomBytes(32).toString('base64url')
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url')

  pendingTransactions.set(state, { provider: req.params.provider, codeVerifier, createdAt: Date.now() })

  const params = new URLSearchParams({
    client_id: provider.clientId,
    redirect_uri: provider.redirectUri,
    response_type: 'code',
    scope: provider.scope,
    state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256'
  })

  res.redirect(`${provider.authorizeUrl}?${params.toString()}`)
})

router.get('/:provider/callback', async (req, res) => {
  const providerKey = req.params.provider
  const provider = PROVIDERS[providerKey]
  if (!provider) {
    res.status(404).send('Fournisseur inconnu.')
    return
  }

  const { code, state, error } = req.query

  if (error) {
    res.redirect(`/oauth-error.html?provider=${encodeURIComponent(providerKey)}&reason=${encodeURIComponent(error)}`)
    return
  }

  const transaction = pendingTransactions.get(state)
  if (state) pendingTransactions.delete(state)

  if (!transaction || transaction.provider !== providerKey) {
    res.redirect(`/oauth-error.html?provider=${encodeURIComponent(providerKey)}&reason=invalid_state`)
    return
  }

  try {
    const tokenResponse = await fetch(provider.tokenUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json'
      },
      body: new URLSearchParams({
        client_id: provider.clientId,
        client_secret: provider.clientSecret,
        code,
        redirect_uri: provider.redirectUri,
        grant_type: 'authorization_code',
        code_verifier: transaction.codeVerifier
      })
    })

    const tokenData = await tokenResponse.json()
    if (!tokenResponse.ok || !tokenData.access_token) {
      res.redirect(`/oauth-error.html?provider=${encodeURIComponent(providerKey)}&reason=token_exchange_failed`)
      return
    }

    const profile = await provider.fetchProfile(tokenData.access_token)
    if (!profile?.id) {
      res.redirect(`/oauth-error.html?provider=${encodeURIComponent(providerKey)}&reason=profile_fetch_failed`)
      return
    }

    const user = upsertOAuthUser(providerKey, profile)
    issueSession(res, user)

    if (providerKey === 'batauth') {
      res.cookie('batauthToken', tokenData.access_token, {
        httpOnly: true,
        sameSite: 'strict',
        secure: process.env.NODE_ENV === 'production',
        maxAge: (tokenData.expires_in || 900) * 1000
      })
    }

    res.redirect('/dashboard.html')
  } catch (err) {
    res.redirect(`/oauth-error.html?provider=${encodeURIComponent(providerKey)}&reason=server_error`)
  }
})

module.exports = router
