async function loadDashboard() {
  const meResponse = await apiFetch('/api/user/me')
  if (!meResponse) return
  if (meResponse.ok) {
    const me = await meResponse.json()
    document.getElementById('welcome').innerText = `Bienvenue, Justicier ${me.username}`
  }

  const secretsResponse = await apiFetch('/api/secrets')
  if (!secretsResponse) return
  const arsenal = document.getElementById('arsenal')

  if (secretsResponse.status === 403) {
    arsenal.innerText = "Accès refusé : scope 'armory:weapons' manquant sur ce compte."
    return
  }

  const gadgets = await secretsResponse.json()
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
  window.location.href = '/index.html'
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

async function callBatmobile(endpoint, format) {
  const messageElement = document.getElementById('batmobile-message')
  const response = await apiFetch(endpoint)
  if (!response) return

  const data = await response.json().catch(() => ({}))

  if (response.ok) {
    messageElement.style.color = 'green'
    messageElement.innerText = format(data)
  } else {
    messageElement.style.color = 'red'
    messageElement.innerText = data.error
  }
}

document.getElementById('batmobile-status-btn').addEventListener('click', () => {
  callBatmobile('/api/batmobile/status', data => `Statut : ${data.status} (carburant ${data.fuel})`)
})

document.getElementById('batmobile-control-btn').addEventListener('click', () => {
  callBatmobile('/api/batmobile/control', data => `${data.message} Code : ${data.launchCode}`)
})

document.getElementById('missions-btn').addEventListener('click', async () => {
  const messageElement = document.getElementById('missions-message')
  const list = document.getElementById('missions-list')
  list.innerHTML = ''

  const response = await apiFetch('/api/missions')
  if (!response) return

  const data = await response.json().catch(() => ({}))

  if (!response.ok) {
    messageElement.style.color = 'red'
    messageElement.innerText = data.error
    return
  }

  messageElement.innerText = ''
  data.forEach(mission => {
    const item = document.createElement('li')
    item.innerText = `${mission.title} — ${mission.status}`
    list.appendChild(item)
  })
})
