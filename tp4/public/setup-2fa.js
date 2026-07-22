let enrolledUsername = null

document.getElementById('init-form').onsubmit = async e => {
  e.preventDefault()
  const username = document.getElementById('username').value
  const password = document.getElementById('password').value
  const messageElement = document.getElementById('init-message')

  const response = await fetch('/api/auth/2fa/init', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password })
  })

  const data = await response.json().catch(() => ({}))

  if (!response.ok) {
    messageElement.style.color = 'red'
    messageElement.innerText = data.error || 'Erreur lors de la génération.'
    return
  }

  enrolledUsername = username
  document.getElementById('qr-code').src = data.qrCode
  document.getElementById('secret-fallback').innerText = data.secret
  document.getElementById('step-credentials').style.display = 'none'
  document.getElementById('step-scan').style.display = 'block'
}

document.getElementById('confirm-form').onsubmit = async e => {
  e.preventDefault()
  const code = document.getElementById('code').value
  const messageElement = document.getElementById('confirm-message')

  const response = await fetch('/api/auth/2fa/confirm', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: enrolledUsername, code })
  })

  const data = await response.json().catch(() => ({}))

  if (!response.ok) {
    messageElement.style.color = 'red'
    messageElement.innerText = data.error || 'Code invalide.'
    return
  }

  messageElement.style.color = 'green'
  messageElement.innerText = `${data.message} Redirection vers la connexion...`
  setTimeout(() => { window.location.href = '/login.html' }, 1500)
}
