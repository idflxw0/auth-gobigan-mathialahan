async function loadDashboard() {
  const meResponse = await apiFetch('/api/user/me')
  if (!meResponse) return
  if (meResponse.ok) {
    const me = await meResponse.json()
    document.getElementById('welcome').innerText = `Bienvenue, Justicier ${me.username}`
  }

  const secretsResponse = await apiFetch('/api/secrets')
  if (!secretsResponse) return
  const gadgets = await secretsResponse.json()
  const arsenal = document.getElementById('arsenal')
  gadgets.forEach(gadget => {
    const card = document.createElement('div')
    card.style.border = '1px solid #ccc'
    card.style.padding = '1rem'
    card.innerHTML = `
      <i class="${gadget.icon}"></i>
      <h3>${gadget.name}</h3>
      <p>${gadget.desc}</p>
    `
    arsenal.appendChild(card)
  })
}

loadDashboard()

document.getElementById('logout-btn').addEventListener('click', async () => {
  await fetch('/auth/logout', { method: 'POST', credentials: 'same-origin' })
  window.location.href = '/login.html'
})

document.getElementById('change-password-form').onsubmit = async e => {
  e.preventDefault()
  const oldPassword = document.getElementById('old-password').value
  const newPassword = document.getElementById('new-password').value
  const messageElement = document.getElementById('password-message')

  const response = await apiFetch('/api/auth/change-password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ oldPassword, newPassword })
  })
  if (!response) return

  const data = await response.json().catch(() => ({}))

  if (response.ok) {
    messageElement.style.color = 'green'
    messageElement.innerText = data.message
    e.target.reset()
  } else {
    messageElement.style.color = 'red'
    messageElement.innerText = data.error
  }
}

document.getElementById('secret-batmobile-btn').addEventListener('click', async () => {
  const messageElement = document.getElementById('batmobile-message')
  const response = await apiFetch('/api/user/secret-batmobile')
  if (!response) return

  if (response.status === 403) {
    window.location.href = '/verify-2fa.html'
    return
  }

  const data = await response.json()
  if (response.ok) {
    messageElement.style.color = 'green'
    messageElement.innerText = `${data.message} Code : ${data.launchCode}`
  } else {
    messageElement.style.color = 'red'
    messageElement.innerText = data.error
  }
})
