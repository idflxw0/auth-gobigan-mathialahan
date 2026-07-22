function getScopesForRole(role) {
  if (role === 'ADMIN') {
    return ['computers:read', 'computers:admin', 'batmobile:control', 'batmobile:status', 'armory:weapons']
  }
  return ['computers:read', 'batmobile:status']
}

module.exports = { getScopesForRole }
