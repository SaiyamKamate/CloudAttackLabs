import { useState } from 'react'
import { api } from '../api.js'
import { useAuth, usePlatform } from '../lib/context.js'
import { backendLabel, backendTone } from '../lib/nav.js'
import { falcoState, telemetryState } from '../lib/describe.js'
import { fmt } from '../lib/format.js'
import { useApi } from '../lib/hooks.js'
import { useAction } from '../lib/useAction.js'
import { ROLE_HELP, ROLES } from '../lib/roles.js'
import { Field, KeyValue, PageHeader, Panel, Tabs } from '../components/ui/Layout.jsx'
import { ThemeChoice } from '../components/ui/ThemeSwitcher.jsx'
import { StatusBadge } from '../components/ui/Badges.jsx'
import { ErrorState, LoadingState } from '../components/ui/States.jsx'
import DataTable from '../components/ui/DataTable.jsx'
import RiskModelPanel from '../components/domain/RiskModelPanel.jsx'
import ResponsePolicyPanel from '../components/domain/ResponsePolicyPanel.jsx'

// The user's own preferences, platform information and, for admins, the users.
export default function SettingsPage({ sidebarCollapsed, setSidebarCollapsed }) {
  const { backend, labs, activeLab, labDetail, selectLab } = usePlatform()
  const { user, can } = useAuth()
  const [tab, setTab] = useState('general')

  const tabs = [
    { key: 'general', label: 'General' },
    can('admin') && { key: 'users', label: 'Users' },
    { key: 'risk', label: 'Risk model' },
    { key: 'policy', label: 'Response policy' },
    { key: 'platform', label: 'Platform' },
  ].filter(Boolean)

  return (
    <>
      <PageHeader title="Settings" subtitle="Your account and display preferences, users, and the rules the platform works by. Backend settings are read from .env and cannot be changed here." />
      <div className="stack">
        <Tabs tabs={tabs} active={tab} onChange={setTab} />
        {tab === 'general' && (
          <div className="grid grid-2 grid-even-top">
            <Panel title="Display">
              <div className="stack">
                <Field label="Theme" group hint="System follows this device’s own light or dark setting. The choice is kept in this browser.">
                  <div><ThemeChoice /></div>
                </Field>
                <Field label="Navigation" group>
                  <label className="choice">
                    <input type="checkbox" checked={sidebarCollapsed} onChange={(e) => setSidebarCollapsed(e.target.checked)} />
                    Collapse the sidebar to icons
                  </label>
                </Field>
                <Field label="Active lab" group hint="Without a remembered choice, the dashboard picks a running lab, or the first one.">
                  <div className="row">
                    <span>{activeLab?.name ?? 'none'}</span>
                    <button className="btn btn-sm" onClick={() => selectLab(null)}>Forget choice</button>
                  </div>
                </Field>
              </div>
            </Panel>
            <Panel title="Your account">
              <KeyValue rows={[
                ['User', user.username],
                ['Role', <span key="r" className="cap">{user.role}</span>],
                ['What it allows', ROLE_HELP[user.role]],
                ['Last login', user.last_login_at ? fmt(user.last_login_at) : '—'],
                ['Audit', 'Every action you take is recorded under this user name.'],
              ]} />
            </Panel>
          </div>
        )}
        {tab === 'users' && can('admin') && <UsersPanel me={user} />}
        {tab === 'risk' && <RiskModelPanel />}
        {tab === 'policy' && <ResponsePolicyPanel />}
        {tab === 'platform' && (
          <div className="grid grid-2 grid-even-top">
            <Panel title="Backend">
              <KeyValue rows={[
                ['Connection', <StatusBadge key="c" tone={backendTone(backend.state)}>{backendLabel(backend.state)}</StatusBadge>],
                ['API base', <code key="b">/api/v1</code>],
                ['Last checked', backend.checkedAt ? fmt(backend.checkedAt) : '—'],
                ['Error', backend.error ?? 'none'],
              ]} />
            </Panel>
            <Panel title="Active lab">
              <KeyValue rows={[
                ['Lab', activeLab ? `${activeLab.name} (${activeLab.status})` : 'none'],
                ['Labs in total', labs ? labs.length : '—'],
                ['SHOPCLOUD_URL', labDetail?.target_url?.url ?? '—'],
                ['Telemetry source', labDetail ? telemetryState(labDetail.telemetry, activeLab?.environment === 'external').detail : '—'],
                ['Falco', labDetail ? falcoState(labDetail.falco).detail : '—'],
              ]} />
            </Panel>
          </div>
        )}
      </div>
    </>
  )
}

const NEW_USER = { username: '', password: '', role: 'viewer' }

function UsersPanel({ me }) {
  const users = useApi(() => api.listUsers(), [])
  const [busy, run] = useAction()
  const [form, setForm] = useState(NEW_USER)

  async function create(event) {
    event.preventDefault()
    const outcome = await run('Create user', () => api.createUser(form), { success: (u) => `User ${u.username} created` })
    if (outcome.ok) {
      setForm(NEW_USER)
      users.reload()
    }
  }

  async function update(u, body, label) {
    const outcome = await run(label, () => api.updateUser(u.id, body), { success: `${u.username} updated; their sessions were ended` })
    if (outcome.ok) users.reload()
  }

  return (
    <div className="stack">
      <Panel title="Add a user" flush>
        <form onSubmit={create} className="form-grid panel-body" style={{ alignItems: 'start' }} autoComplete="off">
          <Field label="User name" hint="3 or more lower-case letters, digits, dots or dashes.">
            <input className="input" required pattern="[a-z][a-z0-9_.\-]{2,63}" value={form.username}
              onChange={(e) => setForm({ ...form, username: e.target.value.toLowerCase() })} />
          </Field>
          <Field label="Password" hint="At least 10 characters.">
            <input className="input" type="password" required minLength={10} autoComplete="new-password"
              value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
          </Field>
          <Field label="Role" hint={ROLE_HELP[form.role]}>
            <select className="select" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
              {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </Field>
          <div style={{ paddingTop: 22 }}>
            <button className="btn btn-primary" type="submit" disabled={Boolean(busy)}>Add user</button>
          </div>
        </form>
      </Panel>
      <Panel title="Users" meta={users.data?.length} flush>
        {users.loading && <LoadingState compact />}
        {users.error && !users.data && <ErrorState compact message={users.error} onRetry={users.reload} />}
        {users.data && (
          <DataTable
            rowKey={(u) => u.id}
            rows={users.data}
            columns={[
              { key: 'username', header: 'User', render: (u) => <span className="cell-title">{u.username}{u.id === me.id ? ' (you)' : ''}</span> },
              {
                key: 'role', header: 'Role', render: (u) => (
                  <select className="select" aria-label={`Role of ${u.username}`} value={u.role} disabled={Boolean(busy)}
                    onChange={(e) => update(u, { role: e.target.value }, 'Change role')}>
                    {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                  </select>
                ),
              },
              { key: 'is_active', header: 'Status', render: (u) => <StatusBadge tone={u.is_active ? 'ok' : 'neutral'}>{u.is_active ? 'active' : 'disabled'}</StatusBadge> },
              { key: 'last_login_at', header: 'Last login', render: (u) => <span className="cell-time">{u.last_login_at ? fmt(u.last_login_at) : 'never'}</span> },
              {
                key: 'actions', header: '', render: (u) => (
                  <button className={`btn btn-sm${u.is_active ? ' btn-danger' : ''}`} disabled={Boolean(busy)}
                    onClick={() => update(u, { is_active: !u.is_active }, u.is_active ? 'Disable user' : 'Enable user')}>
                    {u.is_active ? 'Disable' : 'Enable'}
                  </button>
                ),
              },
            ]}
            footer="Changing a role, disabling a user or resetting a password ends that user's sessions. The last active admin cannot be demoted or disabled."
          />
        )}
      </Panel>
    </div>
  )
}
