// Retry Pattern : encapsule fetch pour rafraîchir automatiquement un accessToken expiré
// et rejouer la requête initiale de manière transparente pour l'utilisateur.
async function apiFetch(url, options = {}) {
  let response = await fetch(url, { ...options, credentials: 'same-origin' })

  if (response.status === 401) {
    console.log('Jeton d\'accès expiré, rafraîchissement en cours...')

    const refreshResponse = await fetch('/api/auth/refresh', {
      method: 'POST',
      credentials: 'same-origin'
    })

    if (!refreshResponse.ok) {
      console.log('Rafraîchissement impossible, redirection vers la connexion.')
      window.location.href = '/login.html'
      return null
    }

    console.log('Rafraîchissement réussi, nouvelle tentative de la requête initiale...')
    response = await fetch(url, { ...options, credentials: 'same-origin' })
  }

  return response
}
