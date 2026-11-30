import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, SESSION_ENDED } from '../../api.js'
import { AuthContext } from '../../lib/context.js'
import { hasRole } from '../../lib/roles.js'
import LoginPage from '../../pages/LoginPage.jsx'
import { LoadingState } from '../ui/States.jsx'

// Who is logged in. Until GET /auth/me answers, nothing else is shown; without a
// session, only the login page. Any 401 later (expired or revoked session) brings
// the login page back.
export default function AuthProvider({ children }) {
  const [state, setState] = useState({ status: 'checking', user: null, error: null })

  useEffect(() => {
    let alive = true
    api.me()
      .then((user) => { if (alive) setState({ status: 'in', user, error: null }) })
      .catch((err) => { if (alive) setState({ status: 'out', user: null, error: err.status === 401 ? null : err.message }) })
    const ended = () => setState((s) => (s.status === 'in' ? { status: 'out', user: null, error: 'Your session ended. Log in again.' } : s))
    window.addEventListener(SESSION_ENDED, ended)
    return () => { alive = false; window.removeEventListener(SESSION_ENDED, ended) }
  }, [])

  const login = useCallback(async (username, password) => {
    const answer = await api.login(username, password)
    setState({ status: 'in', user: answer.user, error: null })
  }, [])

  const logout = useCallback(async () => {
    try { await api.logout() } catch { /* the session may already be gone */ }
    setState({ status: 'out', user: null, error: null })
  }, [])

  const value = useMemo(() => ({
    user: state.user,
    can: (role) => hasRole(state.user, role),
    logout,
  }), [state.user, logout])

  if (state.status === 'checking') return <div style={{ padding: 40 }}><LoadingState /></div>
  if (state.status === 'out') return <LoginPage onLogin={login} notice={state.error} />
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}
