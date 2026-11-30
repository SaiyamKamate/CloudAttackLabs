// Dashboard roles, lowest first. Each role may do everything the roles before it may.
// The backend enforces these; the dashboard only hides or disables what would be refused.
export const ROLES = ['viewer', 'operator', 'approver', 'admin']

export const ROLE_HELP = {
  viewer: 'Read everything',
  operator: 'Run scenarios, manage labs, request responses, close incidents',
  approver: 'Also approve or reject response actions',
  admin: 'Also register and authorize targets, and manage users',
}

export function hasRole(user, needed) {
  if (!user || !user.is_active) return false
  return ROLES.indexOf(user.role) >= ROLES.indexOf(needed)
}
