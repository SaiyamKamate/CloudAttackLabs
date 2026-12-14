import { useState } from 'react'
import { Callout, Field } from '../components/ui/Layout.jsx'
import { ThemeMenu } from '../components/ui/ThemeSwitcher.jsx'
import Brand from '../components/ui/Brand.jsx'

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
    <div className="login">
      <header className="login-bar">
        <span className="login-brand"><Brand /></span>
        <ThemeMenu />
      </header>
      <main className="login-main">
        <section className="login-card">
          <h1>Log in</h1>
          <p className="muted" style={{ margin: 0 }}>Cloud attack simulation, detection and response lab.</p>
          <form onSubmit={submit}>
            {notice && !error && <Callout tone="info">{notice}</Callout>}
            {error && <div role="alert"><Callout tone="crit">{error}</Callout></div>}
            <Field label="Username">
              <input className="input" autoFocus autoComplete="username" required value={username}
                onChange={(e) => setUsername(e.target.value)} />
            </Field>
            <Field label="Password">
              <input className="input" type="password" autoComplete="current-password" required value={password}
                onChange={(e) => setPassword(e.target.value)} />
            </Field>
            <button className="btn btn-primary" type="submit" disabled={busy}>{busy ? 'Logging in…' : 'Log in'}</button>
            <details className="details">
              <summary>First time here?</summary>
              <div className="small muted">
                The first admin is <code>CAL_ADMIN_USERNAME</code> and <code>CAL_ADMIN_PASSWORD</code> from your <code>.env</code>;
                scripts/setup.sh creates them. An admin adds other users in Settings.
              </div>
            </details>
          </form>
        </section>
      </main>
    </div>
  )
}
