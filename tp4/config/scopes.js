// Défini les autorisations (scopes) accordées à chaque rôle, façon OAuth2.
// Ces scopes sont embarqués dans le payload du JWT lors de son émission.
function getScopesForRole(role) {
  if (role === 'ADMIN') {
    return ['computers:read', 'computers:admin', 'batmobile:control', 'batmobile:status', 'armory:weapons']
  }
  return ['computers:read', 'batmobile:status']
}

module.exports = { getScopesForRole }
