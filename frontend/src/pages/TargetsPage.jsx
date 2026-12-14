import { useState } from 'react'
import { CheckCircle2, Circle, ExternalLink, MinusCircle, XCircle } from 'lucide-react'
import { api } from '../api.js'
import { useAuth, usePlatform, useUI } from '../lib/context.js'
import { useApi, useInterval, useNow } from '../lib/hooks.js'
import { useAction } from '../lib/useAction.js'
import { navigate } from '../lib/router.js'
import { labStatusTone } from '../lib/describe.js'
import { fmt, fmtAgo, humanize } from '../lib/format.js'
import { Callout, Field, KeyValue, PageHeader, Panel, RefreshButton } from '../components/ui/Layout.jsx'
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
  const { labs, activeLabId, refreshLabs, refreshLabDetail, selectLab } = usePlatform()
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
        subtitle="What scenarios may be run against: the local Docker labs, and applications registered by URL that run on their own."
        actions={
          <>
            <RefreshButton onClick={targets.reload} refreshing={targets.refreshing} />
            <button className="btn btn-primary" onClick={() => setRegistering((r) => !r)} disabled={!isAdmin}
              title={isAdmin ? undefined : 'Needs the admin role'}>Register target</button>
          </>
        }
      />
      <div className="stack">
        {showForm && (
          <Panel title="Register a target">
            <form onSubmit={register} className="stack" autoComplete="off">
              <Field label="Connection method" group>
                <div className="stack-sm">
                  {methods.map((m) => (
                    <label key={m.id} className={`choice${m.available ? '' : ' disabled'}`}>
                      <input type="radio" name="method" disabled={!m.available} checked={method === m.id}
                        onChange={() => { setMethod(m.id); setForm({ ...form, config: {}, secrets: {} }) }} />
                      <span>
                        {m.label}
                        {!m.available && <span> (not available yet{m.planned_phase ? `, ${m.planned_phase}` : ''})</span>}
                        <div className="small dim">{m.description}</div>
                      </span>
                    </label>
                  ))}
                </div>
              </Field>
              {connector && <Callout tone="info" title={connector.label}>{connector.description}</Callout>}
              <div className="form-grid">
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
                <button className="btn btn-primary" type="submit" disabled={Boolean(busy) || !connector}>Register</button>
                <span className="small muted fill">Registering only checks the URL against the lab policy. Nothing is sent to the target. Secrets are stored encrypted and never shown again.</span>
              </div>
            </form>
          </Panel>
        )}

        <section>
          <div className="group-head">
            <h2>Local lab environments</h2>
            <p>Run and reset by CloudAttackLab in Docker. <a href="#/labs">Manage labs</a></p>
          </div>
          <LocalEnvironments labs={(labs ?? []).filter((l) => l.environment !== 'external')} activeLabId={activeLabId} onSelect={selectLab} />
        </section>

        <section className="stack" style={{ gap: 12 }}>
          <div className="group-head" style={{ marginBottom: 0 }}>
            <h2>Registered external targets</h2>
            <p>Run outside CloudAttackLab. Each needs a verified connection and an active authorization before any attack traffic.</p>
          </div>
        {targets.loading && <Panel><LoadingState /></Panel>}
        {targets.error && !targets.data && <Panel><ErrorState message={targets.error} onRetry={targets.reload} /></Panel>}
        {targets.data && list.length === 0 && !showForm && (
          <Panel><EmptyState title="No registered targets" message={isAdmin ? 'Register an application by its URL to begin.' : 'An admin registers targets.'} /></Panel>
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
        </section>
      </div>
    </>
  )
}

const STEP_ICONS = { ok: CheckCircle2, fail: XCircle, na: MinusCircle, todo: Circle }
const STEP_CLASS = { ok: 'check-ok', fail: 'check-fail' }

function Step({ state, title, detail, action }) {
  const Icon = STEP_ICONS[state] || Circle
  return (
    <li>
      <Icon size={16} className={STEP_CLASS[state] || 'check-unknown'} aria-hidden="true" />
      <div className="fill">
        <div className="procedure-title">{title}</div>
        <div className="muted break">{detail}</div>
      </div>
      {action || <span />}
    </li>
  )
}

const CAPABILITY_TONE = { supported: 'ok', unverified: 'warn', unsupported: 'neutral' }
function capabilityLabel(name) {
  if (name === 'connection') return 'Connection'
  if (name === 'telemetry') return 'Telemetry collection'
  const [kind, id] = name.split(':')
  return kind === 'scenario' ? `Scenario: ${id}` : kind === 'response' ? `Response: ${humanize(id)}` : name
}

// What was verified on this target, and why anything is not available.
function Capabilities({ checks }) {
  const usable = checks.filter((c) => c.status === 'supported').length
  return (
    <details className="details target-more">
      <summary>What CloudAttackLab can do with this target ({usable} of {checks.length} supported)</summary>
      <div className="table-wrap boxed">
        <table className="table compact">
          <thead><tr><th>Capability</th><th>Status</th><th>Why</th></tr></thead>
          <tbody>
            {checks.map((c) => (
              <tr key={c.capability}>
                <td>{capabilityLabel(c.capability)}</td>
                <td><StatusBadge tone={CAPABILITY_TONE[c.status] || 'neutral'}>{c.status}</StatusBadge></td>
                <td className="wrap muted">{c.reason}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  )
}

// The lab environments CloudAttackLab runs itself, for contrast with the
// registered targets below. They are managed on the Labs page.
function LocalEnvironments({ labs, activeLabId, onSelect }) {
  return (
    <Panel flush>
      <DataTable
        rows={labs}
        rowKey={(l) => l.id}
        empty={<EmptyState compact title="No local lab yet" action={<a className="btn btn-sm" href="#/labs">Create a lab</a>} />}
        columns={[
          { key: 'name', header: 'Environment', render: (l) => <span className="cell-title">{l.name}</span> },
          { key: 'status', header: 'Status', render: (l) => <StatusBadge tone={labStatusTone(l.status)}>{l.status}</StatusBadge> },
          { key: 'target', header: 'Application', render: (l) => <span className="cap">{l.target}</span> },
          { key: 'auth', header: 'Authorization', render: () => <span className="muted">Not needed: isolated Docker lab</span> },
          {
            key: 'use', header: '', num: true, render: (l) => (l.id === activeLabId
              ? <span className="dim">Active lab</span>
              : <button className="btn btn-sm" onClick={() => onSelect(l.id)}>Make active</button>),
          },
        ]}
      />
    </Panel>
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
  const statusLabel = active ? 'authorized' : telemetryOk ? 'verified' : verified ? 'connection verified' : 'registered only'
  const expiresIn = active ? Math.max(0, Math.round((new Date(active.expires_at) - now) / 60000)) : null
  const healthTone = t.health_status === 'healthy' ? 'ok' : t.health_status ? 'crit' : 'neutral'

  return (
    <Panel
      flush
      title={t.name}
      meta={<StatusBadge boxed tone={statusTone}>{statusLabel}</StatusBadge>}
      actions={
        <>
          <a className="btn" href={t.base_url} target="_blank" rel="noreferrer">Open application <ExternalLink size={13} /></a>
          <button className="btn" disabled={Boolean(busy) || !isOperator} title={isOperator ? 'One unauthenticated health request' : 'Needs the operator role'}
            onClick={() => act('Health check', () => api.checkTargetHealth(t.id), (r) => `Health: ${r.health_status}`)}>
            Check health
          </button>
          {runsScenarios && (
            <button className="btn btn-primary" onClick={onUse} disabled={!active}
              title={active ? 'Select this target’s lab and go to the scenarios' : 'Authorize an experiment first'}>
              Use for a run
            </button>
          )}
        </>
      }
    >
      <>
        {detail.data && !detail.data.url_allowed && (
          <div className="panel-body"><Callout tone="crit" title="URL refused by the current policy">{detail.data.url_error} Nothing is sent to this target.</Callout></div>
        )}
        <div className="target-cols">
          <div className="stack">
            <KeyValue rows={[
              ['Health', (
                <span key="h" className="row">
                  <StatusBadge tone={healthTone}>{t.health_status ?? 'not checked'}</StatusBadge>
                  {t.last_health_at && <span className="dim small">checked {fmtAgo(t.last_health_at, now)}</span>}
                </span>
              )],
              ['URL', <span key="u" className="mono">{t.base_url}</span>],
              ['Pinned address', <span key="a" className="mono">{t.resolved_ip}:{t.port}</span>],
              ['Connector', connector ? connector.label : t.kind],
              ['Asset criticality', <span key="c" className="cap">{t.criticality}</span>],
              ['Instance', t.instance_id ? <span key="i" className="mono">{t.instance_id}</span> : '—'],
              ['App version', t.app_version ?? '—'],
              ['Features', t.capabilities?.length ? t.capabilities.map(humanize).join(', ') : '—'],
            ]} />
            {t.last_health_error && t.health_status !== 'healthy' && <Callout tone="warn">{t.last_health_error}</Callout>}
          </div>
          <ol className="procedure">
            <Step state="ok" title="1. Registered" detail={`URL approved by the lab policy ${fmtAgo(t.created_at, now)}. Nothing was sent.`} />
            <Step
              state={verified ? 'ok' : 'todo'}
              title={verified ? '2. Connection verified' : '2. Verify the connection'}
              detail={verified
                ? `The connection check passed ${fmtAgo(t.verified_at, now)}.`
                : runsScenarios
                  ? 'Sends GET /health and a signed handshake. The application must prove it holds the integration key.'
                  : 'Sends one GET to the health path. A 2xx answer proves only that the application is reachable.'}
              action={<button className="btn btn-sm" disabled={Boolean(busy) || !isAdmin} title={adminOnly} onClick={() => act('Verify connection', () => api.verifyTarget(t.id), 'Connection verified')}>{verified ? 'Verify again' : 'Verify connection'}</button>}
            />
            <Step
              state={!hasTelemetry ? 'na' : telemetryOk ? 'ok' : 'todo'}
              title={!hasTelemetry ? '3. Telemetry not available' : telemetryOk ? '3. Telemetry verified' : '3. Verify telemetry'}
              detail={!hasTelemetry
                ? (checks.find((c) => c.capability === 'telemetry')?.reason ?? 'This connector collects no telemetry.')
                : telemetryOk
                  ? `A test security event was read back through the signed event feed ${fmtAgo(t.telemetry_verified_at, now)}.`
                  : 'Asks the application to emit one test event and reads it back through its signed event feed.'}
              action={hasTelemetry && <button className="btn btn-sm" disabled={Boolean(busy) || !verified || !isAdmin} title={adminOnly} onClick={() => act('Verify telemetry', () => api.verifyTargetTelemetry(t.id), 'Telemetry verified')}>{telemetryOk ? 'Verify again' : 'Verify telemetry'}</button>}
            />
            <Step
              state={!runsScenarios ? 'na' : active ? 'ok' : 'todo'}
              title={!runsScenarios ? '4. Experiments not available' : active ? '4. Experiments authorized' : '4. Authorize experiments'}
              detail={!runsScenarios
                ? 'No scenario can run against this kind of target: there is no target-side support to confirm and control an experiment.'
                : active
                  ? `${active.scenario_ids.join(', ')}. ${active.runs_used} of ${active.max_runs} runs used; expires in ${expiresIn} min (${fmt(active.expires_at)}). Granted by ${active.authorized_by}.`
                  : 'No attack traffic is allowed now. An admin gives explicit, time-limited permission for named scenarios.'}
              action={!runsScenarios ? null : active
                ? <button className="btn btn-sm btn-danger" disabled={Boolean(busy) || !isOperator} onClick={revoke}>Revoke…</button>
                : <button className="btn btn-sm" disabled={Boolean(busy) || !telemetryOk || !isAdmin} title={adminOnly} onClick={() => setAuthorizing((a) => !a)} aria-expanded={authorizing}>Authorize…</button>}
            />
          </ol>
        </div>

        {authorizing && !active && (
          <form onSubmit={authorize} className="target-more stack">
            <h3 className="section-title">Authorize an experiment</h3>
            <div className="form-grid">
              <Field label="Scenarios" group hint="Only scenarios whose capabilities were verified on this target are listed.">
                {supportedScenarios.length === 0 && <span className="muted">None: see the capability list below.</span>}
                {supportedScenarios.map((s) => (
                  <label key={s.id} className="choice">
                    <input type="checkbox" checked={auth.scenario_ids.includes(s.id)}
                      onChange={(e) => setAuth({ ...auth, scenario_ids: e.target.checked ? [...auth.scenario_ids, s.id] : auth.scenario_ids.filter((x) => x !== s.id) })} />
                    <span>{s.name}<div className="dim small mono">{s.id}</div></span>
                  </label>
                ))}
              </Field>
              <Field label="Valid for">
                <select className="select" value={auth.duration_minutes} onChange={(e) => setAuth({ ...auth, duration_minutes: Number(e.target.value) })}>
                  {[15, 30, 60].map((m) => <option key={m} value={m}>{m} minutes</option>)}
                </select>
              </Field>
              <Field label="Maximum runs" hint="Recorded under your login.">
                <select className="select" value={auth.max_runs} onChange={(e) => setAuth({ ...auth, max_runs: Number(e.target.value) })}>
                  {[1, 2, 3, 5].map((n) => <option key={n} value={n}>{n}</option>)}
                </select>
              </Field>
            </div>
            <label className="choice">
              <input type="checkbox" checked={auth.acknowledgement} onChange={(e) => setAuth({ ...auth, acknowledgement: e.target.checked })} />
              <span>I confirm that <span className="mono">{t.base_url}</span> is a lab system I control, and I authorize CloudAttackLab to run the selected scenarios against it for the time and number of runs above.</span>
            </label>
            <div className="row">
              <button className="btn btn-primary" type="submit" disabled={Boolean(busy) || !auth.acknowledgement || auth.scenario_ids.length === 0}>Authorize experiment</button>
              <button className="btn" type="button" onClick={() => setAuthorizing(false)}>Cancel</button>
            </div>
          </form>
        )}

        {checks.length > 0 && <Capabilities checks={checks} />}

        {detail.data?.authorizations?.length > 0 && (
          <details className="details target-more">
            <summary>Authorization history ({detail.data.authorizations.length})</summary>
            <div className="panel" style={{ overflow: 'hidden', boxShadow: 'none' }}>
          <DataTable
            compact
            rowKey={(a) => a.id}
            rows={detail.data.authorizations}
            columns={[
              { key: 'status', header: 'Authorization', render: (a) => <StatusBadge tone={a.status === 'active' ? 'ok' : 'neutral'}>{a.status}</StatusBadge> },
              { key: 'scenario_ids', header: 'Scenarios', render: (a) => a.scenario_ids.join(', ') },
              { key: 'authorized_by', header: 'By' },
              { key: 'runs', header: 'Runs', render: (a) => `${a.runs_used} of ${a.max_runs}` },
              { key: 'created_at', header: 'Granted', render: (a) => <span className="cell-time">{fmt(a.created_at)}</span> },
              { key: 'expires_at', header: 'Expires', render: (a) => (a.revoked_at ? `revoked ${fmt(a.revoked_at)}` : fmt(a.expires_at)) },
            ]}
            footer="Every step is also in the audit trail."
          />
            </div>
          </details>
        )}
      </>
    </Panel>
  )
}
