import { useState } from 'react'
import { UserPlus, Users } from 'lucide-react'
import { api } from '../api.js'
import { useAuth, usePlatform } from '../lib/context.js'
import { backendLabel } from '../lib/nav.js'
import { falcoState, telemetryState } from '../lib/describe.js'
import { fmt } from '../lib/format.js'
import { useApi } from '../lib/hooks.js'
import { useAction } from '../lib/useAction.js'
import { ROLE_HELP, ROLES } from '../lib/roles.js'
import { Callout, KeyValue, PageHeader, Panel } from '../components/ui/Layout.jsx'
import { StatusBadge } from '../components/ui/Badges.jsx'
import { ErrorState, LoadingState } from '../components/ui/States.jsx'
import DataTable from '../components/ui/DataTable.jsx'
import RiskModelPanel from '../components/domain/RiskModelPanel.jsx'
import ResponsePolicyPanel from '../components/domain/ResponsePolicyPanel.jsx'

// Platform information, the dashboard's own preferences and, for admins, the users.
export default function SettingsPage({ sidebarCollapsed, setSidebarCollapsed }) {
  const { backend, labs, activeLab, labDetail, selectLab } = usePlatform()
  const { user, can } = useAuth()

  return (
    <>
      <PageHeader title="Settings" subtitle="Your account, users, the risk model and response policy, platform information and dashboard preferences. Backend settings are read from .env and cannot be changed here." />
      <div className="stack">
        <div className="grid grid-2">
          <Panel title="Your account">
            <KeyValue rows={[
              ['User', user.username],
              ['Role', `${user.role} — ${ROLE_HELP[user.role]}`],
              ['Last login', user.last_login_at ? fmt(user.last_login_at) : '—'],
              ['Audit', 'Every action you take is recorded under this user name.'],
            ]} />
          </Panel>
          <Panel title="Backend">
            <KeyValue rows={[
              ['API base', <code key="b">/api/v1</code>],
              ['Connection', backendLabel(backend.state)],
              ['Last checked', backend.checkedAt ? fmt(backend.checkedAt) : '—'],
              ['Error', backend.error ?? 'none'],
            ]} />
          </Panel>
        </div>
        {can('admin') && <UsersPanel me={user} />}
        <RiskModelPanel />
        <ResponsePolicyPanel />
        <Panel title="Active lab configuration">
          <KeyValue rows={[
            ['Lab', activeLab ? `${activeLab.name} (${activeLab.status})` : 'none'],
            ['Labs', labs ? labs.length : '—'],
            ['SHOPCLOUD_URL', labDetail?.target_url?.url ?? '—'],
            ['Telemetry source', labDetail ? telemetryState(labDetail.telemetry).detail : '—'],
            ['Falco', labDetail ? falcoState(labDetail.falco).detail : '—'],
          ]} />
        </Panel>
        <Panel title="Dashboard preferences">
          <div className="stack-sm">
            <label className="row">
              <input type="checkbox" checked={sidebarCollapsed} onChange={(e) => setSidebarCollapsed(e.target.checked)} />
              Collapse the sidebar
            </label>
            <div className="row">
              <button className="btn btn-sm" onClick={() => selectLab(null)}>Forget the selected lab</button>
              <span className="small muted">The dashboard then picks a running lab, or the first lab.</span>
            </div>
          </div>
        </Panel>
        <Callout tone="info" title="Not implemented">
          PDF/CSV export is not part of the backend. It is listed here so it is not mistaken for a working feature.
        </Callout>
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
    <Panel title="Users" icon={Users}>
      <div className="stack">
        <form onSubmit={create} className="row" autoComplete="off">
          <input className="input" required placeholder="username" pattern="[a-z][a-z0-9_.\-]{2,63}" value={form.username}
            onChange={(e) => setForm({ ...form, username: e.target.value.toLowerCase() })} style={{ width: 160 }} />
          <input className="input" type="password" required minLength={10} autoComplete="new-password" placeholder="password (10+ characters)"
            value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} style={{ width: 220 }} />
          <select className="select" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
            {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
          <button className="btn btn-primary" type="submit" disabled={Boolean(busy)}><UserPlus size={14} /> Add user</button>
        </form>
        {users.loading && <LoadingState compact />}
        {users.error && !users.data && <ErrorState compact message={users.error} onRetry={users.reload} />}
        {users.data && (
          <DataTable
            rowKey={(u) => u.id}
            rows={users.data}
            columns={[
              { key: 'username', header: 'User', render: (u) => (u.id === me.id ? `${u.username} (you)` : u.username) },
              {
                key: 'role', header: 'Role', render: (u) => (
                  <select className="select" value={u.role} disabled={Boolean(busy)}
                    onChange={(e) => update(u, { role: e.target.value }, 'Change role')}>
                    {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                  </select>
                ),
              },
              { key: 'is_active', header: 'Status', render: (u) => <StatusBadge tone={u.is_active ? 'ok' : 'neutral'}>{u.is_active ? 'active' : 'disabled'}</StatusBadge> },
              { key: 'last_login_at', header: 'Last login', render: (u) => (u.last_login_at ? fmt(u.last_login_at) : '—') },
              {
                key: 'actions', header: '', render: (u) => (
                  <button className="btn btn-sm" disabled={Boolean(busy)}
                    onClick={() => update(u, { is_active: !u.is_active }, u.is_active ? 'Disable user' : 'Enable user')}>
                    {u.is_active ? 'Disable' : 'Enable'}
                  </button>
                ),
              },
            ]}
            footer="Changing a role, disabling a user or resetting a password ends that user's sessions. The last active admin cannot be demoted or disabled."
          />
        )}
      </div>
    </Panel>
  )
}
