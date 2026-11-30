import { useState } from 'react'
import { CheckCircle2, Circle, ExternalLink, HeartPulse, MinusCircle, Plus, RefreshCw, ShieldCheck, ShieldOff, Target, XCircle } from 'lucide-react'
import { api } from '../api.js'
import { useAuth, usePlatform, useUI } from '../lib/context.js'
import { useApi, useInterval, useNow } from '../lib/hooks.js'
import { useAction } from '../lib/useAction.js'
import { navigate } from '../lib/router.js'
import { fmt, fmtAgo, humanize } from '../lib/format.js'
import { Callout, KeyValue, PageHeader, Panel } from '../components/ui/Layout.jsx'
import { StatusBadge } from '../components/ui/Badges.jsx'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States.jsx'
import DataTable from '../components/ui/DataTable.jsx'

const EMPTY_FORM = { name: '', base_url: 'http://127.0.0.1:8090', criticality: 'medium', config: {}, secrets: {} }
const CRITICALITIES = ['low', 'medium', 'high', 'critical']

// Applications registered by URL that run outside CloudAttackLab, each through a
// connector: the ShopCloud integration (agent) or a plain HTTP application.
// Registering, verifying and authorizing are separate steps; only an active
// authorization lets a scenario send traffic to the target, and only for
// scenarios its verified capabilities support.
export default function TargetsPage() {
  const { refreshLabs, refreshLabDetail, selectLab } = usePlatform()
  const { can } = useAuth()
  const isAdmin = can('admin')
  const targets = useApi(() => api.listTargets(), [])
  const scenarios = useApi(() => api.listScenarios(), [])
  const catalogue = useApi(() => api.listConnectors(), [])
  const [busy, run] = useAction()
  const [registering, setRegistering] = useState(false)
  const [method, setMethod] = useState('agent')
  const [form, setForm] = useState(EMPTY_FORM)

  // Authorizations expire on their own: keep the list current.
  useInterval(() => targets.reload(), 15000, Boolean(targets.data?.length))

  const methods = catalogue.data?.connection_methods ?? []
  const connectors = catalogue.data?.connectors ?? []
  const chosen = methods.find((m) => m.id === method)
  const connector = connectors.find((c) => chosen?.kinds?.includes(c.kind))

  async function after() {
    targets.reload()
    await refreshLabs()
    await refreshLabDetail()
  }

  async function register(event) {
    event.preventDefault()
    const body = {
      name: form.name, kind: connector.kind, base_url: form.base_url, criticality: form.criticality,
      config: form.config, secrets: form.secrets,
    }
    const outcome = await run('Register target', () => api.registerTarget(body), {
      success: (t) => [`${t.name} registered`, 'Nothing was sent to it. Verify the connection next.'],
    })
    if (outcome.ok) {
      setForm(EMPTY_FORM)
      setRegistering(false)
      await after()
    }
  }

  const applicationScenarios = (scenarios.data ?? []).filter((s) => s.type === 'application')
  const list = targets.data ?? []
  const showForm = isAdmin && (registering || (targets.data && list.length === 0))

  return (
    <>
      <PageHeader
        title="Target Management"
        subtitle="Applications that run on their own, outside CloudAttackLab, connected through a connector on approved local lab addresses. What CloudAttackLab may do with each one comes from what was verified, never from the connection alone."
        actions={
          <>
            <button className="btn" onClick={() => targets.reload()} disabled={targets.refreshing}>
              <RefreshCw size={14} className={targets.refreshing ? 'spin' : ''} /> Refresh
            </button>
            <button className="btn btn-primary" onClick={() => setRegistering((r) => !r)} disabled={!isAdmin}
              title={isAdmin ? undefined : 'Needs the admin role'}><Plus size={14} /> Register target</button>
          </>
        }
      />
      <div className="stack">
        {showForm && (
          <Panel title="Register a target" icon={Target}>
            <form onSubmit={register} className="stack-sm" autoComplete="off">
              <Field label="Connection method">
                <div className="stack-sm" style={{ gap: 4 }}>
                  {methods.map((m) => (
                    <label key={m.id} className="row" style={{ alignItems: 'flex-start', flexWrap: 'nowrap', opacity: m.available ? 1 : 0.6 }}>
                      <input type="radio" name="method" disabled={!m.available} checked={method === m.id}
                        onChange={() => { setMethod(m.id); setForm({ ...form, config: {}, secrets: {} }) }} style={{ marginTop: 3 }} />
                      <span>
                        <span style={{ fontWeight: 600 }}>{m.label}</span>
                        {!m.available && <span className="small muted"> — not available yet{m.planned_phase ? ` (${m.planned_phase})` : ''}</span>}
                        <div className="small muted">{m.description}</div>
                      </span>
                    </label>
                  ))}
                </div>
              </Field>
              {connector && <Callout tone="info" title={connector.label}>{connector.description}</Callout>}
              <div className="grid grid-2">
                <Field label="Name" hint="Lower-case letters, digits and dashes.">
                  <input className="input" required pattern="[a-z0-9][a-z0-9\-]{1,39}" value={form.name} placeholder="shopcloud-demo"
                    onChange={(e) => setForm({ ...form, name: e.target.value })} />
                </Field>
                <Field label="Application URL" hint="An IP address or localhost with an approved port, for example http://127.0.0.1:8090.">
                  <input className="input mono" required value={form.base_url}
                    onChange={(e) => setForm({ ...form, base_url: e.target.value })} />
                </Field>
                <Field label="Asset criticality" hint="Used by the risk engine to weigh incidents on this target.">
                  <select className="select" value={form.criticality} onChange={(e) => setForm({ ...form, criticality: e.target.value })}>
                    {CRITICALITIES.map((c) => <option key={c} value={c}>{c}</option>)}
                  </select>
                </Field>
                {(connector?.config_fields ?? []).map((f) => (
                  <Field key={f.name} label={f.label} hint={f.help}>
                    <input className="input mono" required={f.required} maxLength={f.max_length ?? undefined}
                      placeholder={f.default ?? ''} value={form.config[f.name] ?? ''}
                      onChange={(e) => setForm({ ...form, config: { ...form.config, [f.name]: e.target.value || undefined } })} />
                  </Field>
                ))}
                {(connector?.secret_fields ?? []).map((f) => (
                  <Field key={f.name} label={f.label} hint={f.help}>
                    <input className="input mono" type="password" autoComplete="new-password" required={f.required}
                      minLength={f.min_length ?? undefined} maxLength={f.max_length ?? undefined} value={form.secrets[f.name] ?? ''}
                      onChange={(e) => setForm({ ...form, secrets: { ...form.secrets, [f.name]: e.target.value } })} />
                  </Field>
                ))}
              </div>
              <div className="row">
                <button className="btn btn-primary" type="submit" disabled={Boolean(busy) || !connector}><Plus size={14} /> Register</button>
                <span className="small muted">Registering only checks the URL against the lab policy. Nothing is sent to the target. Secrets are stored encrypted and never shown again.</span>
              </div>
            </form>
          </Panel>
        )}

        {targets.loading && <Panel><LoadingState /></Panel>}
        {targets.error && !targets.data && <Panel><ErrorState message={targets.error} onRetry={targets.reload} /></Panel>}
        {targets.data && list.length === 0 && !showForm && (
          <Panel><EmptyState icon={Target} title="No registered targets" message={isAdmin ? 'Register an application by its URL to begin.' : 'An admin registers targets.'} /></Panel>
        )}

        {list.map((t) => (
          <TargetCard
            key={t.id}
            summary={t}
            scenarios={applicationScenarios}
            busy={busy}
            run={run}
            onChanged={after}
            onUse={() => { selectLab(t.lab_id); navigate('scenarios') }}
            connectors={connectors}
          />
        ))}
      </div>
    </>
  )
}

function Field({ label, hint, children }) {
  return (
    <label className="stack-sm" style={{ gap: 4 }}>
      <span className="small" style={{ fontWeight: 600 }}>{label}</span>
      {children}
      {hint && <span className="small muted">{hint}</span>}
    </label>
  )
}

function Step({ state, title, detail, action }) {
  const Icon = state === 'ok' ? CheckCircle2 : state === 'fail' ? XCircle : state === 'na' ? MinusCircle : Circle
  const colour = state === 'ok' ? 'var(--ok, #16a34a)' : state === 'fail' ? 'var(--critical)' : 'var(--text-dim)'
  return (
    <li className="row-between" style={{ padding: '8px 0', borderBottom: '1px solid var(--border)' }}>
      <div className="row" style={{ alignItems: 'flex-start', flexWrap: 'nowrap', minWidth: 0 }}>
        <Icon size={16} style={{ color: colour, flexShrink: 0, marginTop: 1 }} />
        <div style={{ minWidth: 0 }}>
          <div style={{ fontWeight: 600 }}>{title}</div>
          <div className="small muted" style={{ overflowWrap: 'anywhere' }}>{detail}</div>
        </div>
      </div>
      {action}
    </li>
  )
}

const CAPABILITY_TONE = { supported: 'ok', unverified: 'warn', unsupported: 'neutral' }
const CAPABILITY_ICON = { supported: CheckCircle2, unverified: Circle, unsupported: MinusCircle }

function capabilityLabel(name) {
  if (name === 'connection') return 'Connection'
  if (name === 'telemetry') return 'Telemetry collection'
  const [kind, id] = name.split(':')
  return kind === 'scenario' ? `Scenario: ${id}` : kind === 'response' ? `Response: ${humanize(id)}` : name
}

function Capabilities({ checks }) {
  if (!checks?.length) return null
  return (
    <div className="stack-sm" style={{ gap: 2 }}>
      <span className="small" style={{ fontWeight: 600 }}>What CloudAttackLab can do with this target</span>
      <ul style={{ listStyle: 'none', padding: 0, margin: 0 }}>
        {checks.map((c) => {
          const Icon = CAPABILITY_ICON[c.status] || Circle
          return (
            <li key={c.capability} className="row" style={{ flexWrap: 'nowrap', alignItems: 'flex-start', padding: '3px 0' }}>
              <Icon size={14} className="muted" style={{ flexShrink: 0, marginTop: 2 }} />
              <span style={{ minWidth: 0 }}>
                <span>{capabilityLabel(c.capability)}</span>{' '}
                <StatusBadge tone={CAPABILITY_TONE[c.status] || 'neutral'}>{c.status}</StatusBadge>
                <div className="small muted" style={{ overflowWrap: 'anywhere' }}>{c.reason}</div>
              </span>
            </li>
          )
        })}
      </ul>
    </div>
  )
}

function TargetCard({ summary, scenarios, busy, run, onChanged, onUse, connectors }) {
  const { confirm } = useUI()
  const { can } = useAuth()
  const isAdmin = can('admin')
  const isOperator = can('operator')
  const now = useNow(15000)
  const detail = useApi(() => api.getTarget(summary.id), [summary.id, summary.status, summary.telemetry_verified_at, summary.active_authorization?.id, summary.active_authorization?.runs_used, summary.health_status])
  const [authorizing, setAuthorizing] = useState(false)
  const [auth, setAuth] = useState({ scenario_ids: [], duration_minutes: 30, max_runs: 3, acknowledgement: false })

  const t = detail.data ?? summary
  const connector = (connectors ?? []).find((c) => c.kind === t.kind)
  const hasTelemetry = (connector?.telemetry_sources ?? []).length > 0
  const runsScenarios = Boolean(connector?.runs_scenarios)
  const verified = t.status === 'verified'
  const telemetryOk = verified && Boolean(t.telemetry_verified_at)
  const active = t.active_authorization
  const checks = detail.data?.capability_checks ?? []
  const supportedScenarios = scenarios.filter((s) => checks.some((c) => c.capability === `scenario:${s.id}` && c.status === 'supported'))
  const adminOnly = isAdmin ? undefined : 'Needs the admin role'

  async function act(label, call, success) {
    const outcome = await run(label, call, { success })
    await onChanged()
    detail.reload()
    return outcome
  }

  async function authorize(event) {
    event.preventDefault()
    const outcome = await act('Authorize', () => api.authorizeTarget(t.id, auth), (a) => [
      'Experiment authorized', `${a.scenario_ids.join(', ')} until ${fmt(a.expires_at)}, at most ${a.max_runs} run(s).`,
    ])
    if (outcome.ok) {
      setAuthorizing(false)
      setAuth((a) => ({ ...a, acknowledgement: false }))
    }
  }

  async function revoke() {
    const ok = await confirm({
      title: 'Revoke this authorization?',
      message: 'No new run or response can start against this target until it is authorized again. A run in progress finishes.',
      confirmLabel: 'Revoke',
      danger: true,
    })
    if (ok) act('Revoke', () => api.revokeAuthorization(t.id, active.id), 'Authorization revoked')
  }

  const statusTone = active ? 'ok' : verified ? 'info' : t.status === 'disabled' ? 'neutral' : 'warn'
  const statusLabel = active ? 'authorized' : telemetryOk ? 'verified' : verified ? 'connection verified' : 'registered'
  const expiresIn = active ? Math.max(0, Math.round((new Date(active.expires_at) - now) / 60000)) : null
  const healthTone = t.health_status === 'healthy' ? 'ok' : t.health_status ? 'crit' : 'neutral'

  return (
    <Panel
      title={t.name}
      icon={Target}
      meta={<StatusBadge tone={statusTone}>{statusLabel}</StatusBadge>}
      actions={
        <>
          <button className="btn" disabled={Boolean(busy) || !isOperator} title={isOperator ? 'One unauthenticated health request' : 'Needs the operator role'}
            onClick={() => act('Health check', () => api.checkTargetHealth(t.id), (r) => `Health: ${r.health_status}`)}>
            <HeartPulse size={14} /> Check health
          </button>
          <a className="btn" href={t.base_url} target="_blank" rel="noreferrer"><ExternalLink size={14} /> Open application</a>
          {runsScenarios && (
            <button className="btn btn-primary" onClick={onUse} disabled={!active}
              title={active ? 'Select this target’s lab and go to the scenarios' : 'Authorize an experiment first'}>
              Use for a run
            </button>
          )}
        </>
      }
    >
      <div className="stack">
        {detail.data && !detail.data.url_allowed && (
          <Callout tone="crit" title="URL refused by the current policy">{detail.data.url_error} Nothing is sent to this target.</Callout>
        )}
        <div className="grid grid-2">
          <KeyValue rows={[
            ['Connector', connector ? connector.label : t.kind],
            ['URL', <span key="u" className="mono">{t.base_url}</span>],
            ['Pinned address', <span key="a" className="mono">{t.resolved_ip}:{t.port}</span>],
            ['Criticality', t.criticality],
          ]} />
          <KeyValue rows={[
            ['Health', <span key="h"><StatusBadge tone={healthTone}>{t.health_status ?? 'not checked'}</StatusBadge>{t.last_health_at ? ` ${fmtAgo(t.last_health_at, now)}` : ''}</span>],
            ['Instance', t.instance_id ? <span key="i" className="mono">{t.instance_id}</span> : '—'],
            ['App version', t.app_version ?? '—'],
            ['Features reported', t.capabilities?.length ? t.capabilities.join(', ') : '—'],
          ]} />
        </div>
        {t.last_health_error && t.health_status !== 'healthy' && <Callout tone="warn">{t.last_health_error}</Callout>}

        <ol style={{ listStyle: 'none', padding: 0, margin: 0 }}>
          <Step state="ok" title="1. Registered" detail={`URL approved by the lab policy ${fmtAgo(t.created_at, now)}. Nothing was sent.`} />
          <Step
            state={verified ? 'ok' : 'todo'}
            title="2. Connection verified"
            detail={verified
              ? `The connection check passed ${fmtAgo(t.verified_at, now)}.`
              : runsScenarios
                ? 'Sends GET /health and a signed handshake. The application must prove it holds the integration key.'
                : 'Sends one GET to the health path. A 2xx answer proves only that the application is reachable.'}
            action={<button className="btn btn-sm" disabled={Boolean(busy) || !isAdmin} title={adminOnly} onClick={() => act('Verify connection', () => api.verifyTarget(t.id), 'Connection verified')}>{verified ? 'Verify again' : 'Verify connection'}</button>}
          />
          <Step
            state={!hasTelemetry ? 'na' : telemetryOk ? 'ok' : 'todo'}
            title="3. Telemetry verified"
            detail={!hasTelemetry
              ? (checks.find((c) => c.capability === 'telemetry')?.reason ?? 'This connector collects no telemetry.')
              : telemetryOk
                ? `A test security event was read back through the signed event feed ${fmtAgo(t.telemetry_verified_at, now)}.`
                : 'Asks the application to emit one test event and reads it back through its signed event feed.'}
            action={hasTelemetry && <button className="btn btn-sm" disabled={Boolean(busy) || !verified || !isAdmin} title={adminOnly} onClick={() => act('Verify telemetry', () => api.verifyTargetTelemetry(t.id), 'Telemetry verified')}>{telemetryOk ? 'Verify again' : 'Verify telemetry'}</button>}
          />
          <Step
            state={!runsScenarios ? 'na' : active ? 'ok' : 'todo'}
            title="4. Authorized for a controlled experiment"
            detail={!runsScenarios
              ? 'No scenario can run against this kind of target: there is no target-side support to confirm and control an experiment.'
              : active
                ? `${active.scenario_ids.join(', ')} · by ${active.authorized_by} · ${active.runs_used}/${active.max_runs} runs used · expires in ${expiresIn} min (${fmt(active.expires_at)})`
                : 'Explicit, time-boxed permission for named scenarios. Registration alone never allows attack traffic.'}
            action={!runsScenarios ? null : active
              ? <button className="btn btn-sm btn-danger" disabled={Boolean(busy) || !isOperator} onClick={revoke}><ShieldOff size={13} /> Revoke</button>
              : <button className="btn btn-sm" disabled={Boolean(busy) || !telemetryOk || !isAdmin} title={adminOnly} onClick={() => setAuthorizing((a) => !a)}><ShieldCheck size={13} /> Authorize</button>}
          />
        </ol>

        {authorizing && !active && (
          <form onSubmit={authorize} className="stack-sm" style={{ padding: 12, border: '1px solid var(--border)', borderRadius: 'var(--radius)' }}>
            <div className="grid grid-2">
              <Field label="Scenarios" hint="Only scenarios whose capabilities were verified on this target are listed.">
                <div className="stack-sm" style={{ gap: 4 }}>
                  {supportedScenarios.length === 0 && <span className="small muted">None: see the capability list below.</span>}
                  {supportedScenarios.map((s) => (
                    <label key={s.id} className="row">
                      <input type="checkbox" checked={auth.scenario_ids.includes(s.id)}
                        onChange={(e) => setAuth({ ...auth, scenario_ids: e.target.checked ? [...auth.scenario_ids, s.id] : auth.scenario_ids.filter((x) => x !== s.id) })} />
                      {s.name} <span className="small muted mono">{s.id}</span>
                    </label>
                  ))}
                </div>
              </Field>
              <div className="stack-sm">
                <Field label="Valid for">
                  <select className="select" value={auth.duration_minutes} onChange={(e) => setAuth({ ...auth, duration_minutes: Number(e.target.value) })}>
                    {[15, 30, 60].map((m) => <option key={m} value={m}>{m} minutes</option>)}
                  </select>
                </Field>
                <Field label="Maximum runs">
                  <select className="select" value={auth.max_runs} onChange={(e) => setAuth({ ...auth, max_runs: Number(e.target.value) })}>
                    {[1, 2, 3, 5].map((n) => <option key={n} value={n}>{n}</option>)}
                  </select>
                </Field>
                <span className="small muted">Recorded under your login.</span>
              </div>
            </div>
            <label className="row" style={{ alignItems: 'flex-start', flexWrap: 'nowrap' }}>
              <input type="checkbox" checked={auth.acknowledgement} onChange={(e) => setAuth({ ...auth, acknowledgement: e.target.checked })} style={{ marginTop: 3 }} />
              <span>I confirm that <span className="mono">{t.base_url}</span> is a lab system I control, and I authorize CloudAttackLab to run the selected scenarios against it for the time and number of runs above.</span>
            </label>
            <div className="row">
              <button className="btn btn-primary" type="submit" disabled={Boolean(busy) || !auth.acknowledgement || auth.scenario_ids.length === 0}>
                <ShieldCheck size={14} /> Authorize experiment
              </button>
              <button className="btn btn-ghost" type="button" onClick={() => setAuthorizing(false)}>Cancel</button>
            </div>
          </form>
        )}

        <Capabilities checks={checks} />

        {detail.data?.authorizations?.length > 0 && (
          <DataTable
            rowKey={(a) => a.id}
            rows={detail.data.authorizations}
            columns={[
              { key: 'status', header: 'Authorization', render: (a) => <StatusBadge tone={a.status === 'active' ? 'ok' : 'neutral'}>{a.status}</StatusBadge> },
              { key: 'scenario_ids', header: 'Scenarios', render: (a) => a.scenario_ids.join(', ') },
              { key: 'authorized_by', header: 'By' },
              { key: 'runs', header: 'Runs', render: (a) => `${a.runs_used}/${a.max_runs}` },
              { key: 'created_at', header: 'Granted', render: (a) => fmt(a.created_at) },
              { key: 'expires_at', header: 'Expires', render: (a) => (a.revoked_at ? `revoked ${fmt(a.revoked_at)}` : fmt(a.expires_at)) },
            ]}
            footer={`Every step is in the audit trail (target ${humanize(t.status)}).`}
          />
        )}
      </div>
    </Panel>
  )
}
