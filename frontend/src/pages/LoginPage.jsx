import { useState } from 'react'
import { LogIn, Shield } from 'lucide-react'
import { Callout } from '../components/ui/Layout.jsx'

// The only page shown without a session.
export default function LoginPage({ onLogin, notice }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)

  async function submit(event) {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await onLogin(username.trim(), password)
    } catch (err) {
      setError(err.message)
      setPassword('')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div style={{ minHeight: '100vh', display: 'grid', placeItems: 'center', padding: 24 }}>
      <section className="panel" style={{ width: '100%', maxWidth: 380 }}>
        <div className="panel-header">
          <h2><Shield size={14} className="muted" />CloudAttackLab</h2>
        </div>
        <form className="panel-body stack-sm" onSubmit={submit}>
          {notice && !error && <Callout tone="info">{notice}</Callout>}
          {error && <Callout tone="crit">{error}</Callout>}
          <label className="stack-sm" style={{ gap: 4 }}>
            <span className="small" style={{ fontWeight: 600 }}>Username</span>
            <input className="input" autoFocus autoComplete="username" required value={username}
              onChange={(e) => setUsername(e.target.value)} />
          </label>
          <label className="stack-sm" style={{ gap: 4 }}>
            <span className="small" style={{ fontWeight: 600 }}>Password</span>
            <input className="input" type="password" autoComplete="current-password" required value={password}
              onChange={(e) => setPassword(e.target.value)} />
          </label>
          <button className="btn btn-primary" type="submit" disabled={busy}><LogIn size={14} /> {busy ? 'Logging in…' : 'Log in'}</button>
          <span className="small muted">
            The first admin is CAL_ADMIN_USERNAME / CAL_ADMIN_PASSWORD from your .env (scripts/setup.sh creates them).
          </span>
        </form>
      </section>
    </div>
  )
}
