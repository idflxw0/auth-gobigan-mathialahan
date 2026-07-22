const username = new URLSearchParams(window.location.search).get('username')

if (!username) {
  window.location.href = '/index.html'
}

document.getElementById('login-2fa-form').onsubmit = async e => {
  e.preventDefault()
  const code = document.getElementById('code').value
  const messageElement = document.getElementById('message')

  const response = await fetch('/api/verify-2fa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ username, code })
  })

  const data = await response.json().catch(() => ({}))

  if (response.ok) {
    window.location.href = '/dashboard.html'
    return
  }

  messageElement.style.color = 'red'
  messageElement.innerText = data.error || 'Erreur de vérification.'
}
