document.getElementById('login-form').onsubmit = async e => {
  e.preventDefault()
  const username = document.getElementById('username').value
  const password = document.getElementById('password').value
  const messageElement = document.getElementById('message')

  const response = await fetch('/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ username, password })
  })

  const data = await response.json().catch(() => ({}))

  if (response.ok && data.requires2FA) {
    window.location.href = `/login-2fa.html?username=${encodeURIComponent(data.username)}`
    return
  }

  messageElement.style.color = 'red'
  messageElement.innerText = data.error || 'Erreur de connexion.'
}
