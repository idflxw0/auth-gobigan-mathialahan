const PROVIDERS = {
  google: {
    authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenUrl: 'https://oauth2.googleapis.com/token',
    clientId: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    redirectUri: process.env.GOOGLE_REDIRECT_URI,
    scope: 'openid email profile',
    async fetchProfile(accessToken) {
      const res = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
        headers: { Authorization: `Bearer ${accessToken}` }
      })
      const data = await res.json()
      return { id: data.sub, email: data.email, name: data.name }
    }
  },

  github: {
    authorizeUrl: 'https://github.com/login/oauth/authorize',
    tokenUrl: 'https://github.com/login/oauth/access_token',
    clientId: process.env.GITHUB_CLIENT_ID,
    clientSecret: process.env.GITHUB_CLIENT_SECRET,
    redirectUri: process.env.GITHUB_REDIRECT_URI,
    scope: 'read:user user:email',
    async fetchProfile(accessToken) {
      const headers = {
        Authorization: `Bearer ${accessToken}`,
        'User-Agent': 'batcave-tp5'
      }
      const profileRes = await fetch('https://api.github.com/user', { headers })
      const profile = await profileRes.json()

      let email = profile.email
      if (!email) {
        const emailsRes = await fetch('https://api.github.com/user/emails', { headers })
        const emails = await emailsRes.json()
        email = emails.find(e => e.primary && e.verified)?.email || null
      }

      return { id: profile.id, email, name: profile.login }
    }
  },

  facebook: {
    authorizeUrl: 'https://www.facebook.com/v19.0/dialog/oauth',
    tokenUrl: 'https://graph.facebook.com/v19.0/oauth/access_token',
    clientId: process.env.FACEBOOK_CLIENT_ID,
    clientSecret: process.env.FACEBOOK_CLIENT_SECRET,
    redirectUri: process.env.FACEBOOK_REDIRECT_URI,
    scope: 'email public_profile',
    async fetchProfile(accessToken) {
      const params = new URLSearchParams({ fields: 'id,name,email', access_token: accessToken })
      const res = await fetch(`https://graph.facebook.com/me?${params.toString()}`)
      const data = await res.json()
      return { id: data.id, email: data.email, name: data.name }
    }
  },

  batauth: {
    authorizeUrl: 'http://localhost:4000/authorize',
    tokenUrl: 'http://localhost:4000/token',
    clientId: 'batcave-client',
    clientSecret: process.env.BATAUTH_CLIENT_SECRET,
    redirectUri: process.env.BATAUTH_REDIRECT_URI,
    scope: 'openid profile',
    async fetchProfile(accessToken) {
      const jwt = require('jsonwebtoken')
      const payload = jwt.verify(accessToken, process.env.BATAUTH_JWT_SECRET)
      return { id: payload.sub, email: payload.email, name: payload.username }
    }
  }
}

module.exports = { PROVIDERS }
