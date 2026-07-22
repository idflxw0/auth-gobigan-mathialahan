document.getElementById('verify-2fa-form').onsubmit = async e => {
  e.preventDefault()
  const code = document.getElementById('code').value
  const messageElement = document.getElementById('message')

  const response = await apiFetch('/auth/verify-2fa', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code })
  })
  if (!response) return

  const data = await response.json().catch(() => ({}))

  if (response.ok) {
    window.location.href = '/dashboard.html'
    return
  }

  messageElement.style.color = 'red'
  messageElement.innerText = data.error || 'Erreur de vérification.'
}
