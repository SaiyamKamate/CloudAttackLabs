import { useMemo, useState } from 'react'
import { Search } from 'lucide-react'
import { api } from '../api.js'
import { useUI } from '../lib/context.js'
import { useApi } from '../lib/hooks.js'
import { useAction } from '../lib/useAction.js'
import { groupBy, mapLimit } from '../lib/data.js'
import { SEV_RANK, highestSeverity, responseStatusTone, responseVerification, runStatusTone } from '../lib/describe.js'
import { fmt, fmtClock, humanize, score, shortId } from '../lib/format.js'
import { href, navigate } from '../lib/router.js'
import { Callout, KeyValue, PageHeader, Panel, RefreshButton, Segmented, Tabs } from '../components/ui/Layout.jsx'
import { SeverityBadge, StatusBadge } from '../components/ui/Badges.jsx'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States.jsx'
import DataTable from '../components/ui/DataTable.jsx'
import FilterCount from '../components/ui/FilterCount.jsx'
import Steps from '../components/ui/Steps.jsx'
import RiskBreakdown, { RiskCell } from '../components/domain/RiskBreakdown.jsx'
import RiskHistory from '../components/domain/RiskHistory.jsx'
import IncidentTimeline from '../components/domain/IncidentTimeline.jsx'
import ResponsePanel from '../components/domain/ResponsePanel.jsx'
import EventTable from '../components/domain/EventTable.jsx'
import AlertDetailDrawer from '../components/domain/AlertDetailDrawer.jsx'
import EventDetailDrawer from '../components/domain/EventDetailDrawer.jsx'

export default function IncidentsPage({ selectedId }) {
  return selectedId ? <IncidentWorkspace incidentId={selectedId} /> : <IncidentList />
}

function IncidentList() {
  const data = useApi(async () => {
    const [incidents, alerts] = await Promise.all([api.listIncidents(), api.listAlerts()])
    const alertsByIncident = groupBy(alerts, (a) => a.incident_id)
    return incidents.map((i) => ({ ...i, alerts: alertsByIncident[i.id] || [], severity: highestSeverity(alertsByIncident[i.id] || []) }))
  }, [])
  const [status, setStatus] = useState('all')
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('')

  const all = useMemo(() => data.data ?? [], [data.data])
  const rows = useMemo(() => {
    const term = search.trim().toLowerCase()
    return all.filter((i) =>
      (status === 'all' || i.status === status) &&
      (!severity || i.severity === severity) &&
      (!term || [i.title, i.id, i.correlation_key, i.run_id].some((v) => v && String(v).toLowerCase().includes(term))),
    )
  }, [all, status, severity, search])
  const open = all.filter((i) => i.status === 'open').length

  return (
    <>
      <PageHeader
        title="Incidents"
        subtitle="Related alerts grouped into one case, with a risk score you can take apart, a timeline and a response."
        actions={<RefreshButton onClick={data.reload} refreshing={data.refreshing} />}
      />
      <Panel flush>
        <div className="filters">
          <Segmented
            label="Status"
            value={status}
            onChange={setStatus}
            options={[
              { value: 'all', label: 'All', count: all.length },
              { value: 'open', label: 'Open', count: open },
              { value: 'closed', label: 'Closed', count: all.length - open },
            ]}
          />
          <div className="search">
            <Search size={14} />
            <input className="input" placeholder="Search title, ID, correlation key…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search incidents" />
          </div>
          <select className="select" value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Highest alert severity">
            <option value="">Any alert severity</option>
            {['critical', 'high', 'medium', 'low', 'info'].map((s) => <option key={s} value={s}>Highest alert: {s}</option>)}
          </select>
          <FilterCount shown={rows.length} total={all.length} onClear={Boolean(search || severity || status !== 'all') && (() => { setSearch(''); setSeverity(''); setStatus('all') })} />
        </div>
        {data.error && !data.data ? <ErrorState message={data.error} onRetry={data.reload} /> : (
          <DataTable
            loading={data.loading}
            rows={rows}
            rowKey={(i) => i.id}
            onRowClick={(i) => navigate('incidents', i.id)}
            initialSort={{ key: 'created_at', dir: 'desc' }}
            empty={<EmptyState compact title={all.length ? 'No incidents match the filters' : 'No incidents yet'} />}
            footer="Incident risk is scored from several factors, so it can be higher than the severity of any one alert: for example, medium alerts can add up to a high-risk incident."
            columns={[
              { key: 'title', header: 'Incident', wrap: true, render: (i) => <><div className="cell-title">{i.title}</div><div className="cell-sub mono">{shortId(i.id)}</div></>, sortValue: (i) => i.title },
              { key: 'status', header: 'Status', render: (i) => <StatusBadge tone={i.status === 'open' ? 'warn' : 'neutral'}>{i.status}</StatusBadge>, sortValue: (i) => i.status },
              { key: 'risk', header: 'Incident risk', render: (i) => <RiskCell value={i.risk_score} level={i.risk_level} />, sortValue: (i) => i.risk_score },
              { key: 'severity', header: 'Highest alert', render: (i) => i.severity ? <SeverityBadge severity={i.severity} /> : <span className="dim">—</span>, sortValue: (i) => SEV_RANK[i.severity] ?? -1 },
              { key: 'alerts', header: 'Alerts', num: true, render: (i) => i.alerts.length, sortValue: (i) => i.alerts.length },
              { key: 'created_at', header: 'Opened', render: (i) => <span className="cell-time">{fmt(i.created_at)}</span>, sortValue: (i) => i.created_at },
            ]}
          />
        )}
      </Panel>
    </>
  )
}

// The strip under the title: how the attack went from execution to response, from the
// incident's own timeline and records.
function AttackFlow({ incident, run }) {
  const t = incident.timeline
  const started = t.find((e) => e.type === 'scenario_started')
  const finished = t.find((e) => e.type === 'scenario_finished')
  const events = t.filter((e) => e.type === 'event')
  const alertsFired = t.filter((e) => e.type === 'alert_fired')
  const response = incident.responses[incident.responses.length - 1]
  const verification = response ? responseVerification(response) : null
  const sources = [...new Set(events.map((e) => e.evidence?.source).filter(Boolean))]

  const steps = [
    {
      name: 'Attack', state: started ? 'done' : 'none',
      value: run ? humanize(run.scenario_id) : started ? 'scenario run' : 'no run recorded',
      sub: started ? `${fmtClock(started.time)}${finished ? ` to ${fmtClock(finished.time)}` : ''}` : undefined,
    },
    {
      name: 'Telemetry', state: events.length ? 'done' : 'none',
      value: `${events.length} event${events.length === 1 ? '' : 's'}`,
      sub: sources.length ? sources.join(', ') : 'none on the timeline',
    },
    {
      name: 'Detection', state: alertsFired.length || incident.alerts.length ? 'done' : 'none',
      value: `${incident.alerts.length} alert${incident.alerts.length === 1 ? '' : 's'}`,
      sub: [...new Set(incident.alerts.map((a) => a.rule_id))].join(', ') || undefined,
    },
    {
      name: 'Incident risk', state: incident.risk_score === null ? 'none' : 'done',
      value: `${score(incident.risk_score)}${incident.risk_level ? `, ${incident.risk_level}` : ''}`,
      sub: `opened ${fmtClock(incident.created_at)}`,
    },
    {
      name: 'Response',
      state: !response ? 'none' : response.status === 'pending_approval' ? 'warn'
        : { ok: 'done', crit: 'fail', warn: 'warn', info: 'active' }[responseStatusTone(response.status)] ?? 'none',
      value: response ? humanize(response.status) : 'none requested',
      sub: response ? `${humanize(response.action)}, verification ${verification.label}` : undefined,
    },
  ]

  return <Steps steps={steps} />
}

function IncidentWorkspace({ incidentId }) {
  const { confirm } = useUI()
  const [busy, act] = useAction()
  const [tab, setTab] = useState('timeline')
  const [alertId, setAlertId] = useState(null)
  const [eventId, setEventId] = useState(null)

  const data = useApi(async () => {
    const incident = await api.getIncident(incidentId)
    const run = incident.run_id ? await api.getRun(incident.run_id).catch(() => null) : null
    return { incident, run }
  }, [incidentId])
  const incident = data.data?.incident
  const run = data.data?.run

  // The events behind every linked alert, for the Evidence tab.
  const alertIds = incident ? incident.alerts.map((a) => a.id).join(',') : ''
  const evidence = useApi(async () => {
    if (!alertIds) return []
    const details = await mapLimit(alertIds.split(','), 6, (id) => api.getAlert(id))
    const seen = new Map()
    for (const d of details) for (const e of d.events) seen.set(e.event_id, e)
    return [...seen.values()].sort((a, b) => a.timestamp.localeCompare(b.timestamp))
  }, [alertIds])

  async function closeIncident() {
    const ok = await confirm({
      title: 'Close this incident?',
      message: 'A closed incident takes no new response. The backend refuses to close it while a response is pending approval.',
      confirmLabel: 'Close incident',
      danger: true,
    })
    if (!ok) return
    await act('Close incident', () => api.closeIncident(incident.id), { success: 'Incident closed' })
    data.reload()
  }

  function openEvidence(item) {
    if (item.kind === 'event') setEventId(item.id)
    else if (item.kind === 'alert') setAlertId(item.id)
    else if (item.kind === 'run') navigate('runs', item.id)
  }

  if (data.loading) return <LoadingState label="Loading incident…" />
  if (!incident) {
    return (
      <>
        <PageHeader back={{ label: 'All incidents', href: href('incidents') }} title="Incident" />
        <Panel><ErrorState message={data.error} onRetry={data.reload} /></Panel>
      </>
    )
  }

  // The timeline as the backend built it, plus the incident's own opening time.
  const timeline = [...incident.timeline, {
    time: incident.created_at,
    type: 'incident_opened',
    description: `Incident opened: ${incident.alerts.length} correlated alert${incident.alerts.length === 1 ? '' : 's'}, risk ${score(incident.risk_score)}.`,
    evidence: { kind: 'incident', id: incident.id, href: `/api/v1/incidents/${incident.id}` },
  }].sort((a, b) => new Date(a.time) - new Date(b.time))
  const severity = highestSeverity(incident.alerts)
  const waiting = incident.responses.some((r) => r.status === 'pending_approval')

  return (
    <>
      <PageHeader
        back={{ label: 'All incidents', href: href('incidents') }}
        title={incident.title}
        subtitle={
          <>
            Opened {fmt(incident.created_at)}
            {run && <>, from scenario <a href={href('scenarios', run.scenario_id)}>{run.scenario_id}</a></>}
            {incident.run_id && <>, run <a href={href('runs', incident.run_id)} className="mono">{shortId(incident.run_id)}</a></>}
          </>
        }
        status={
          <>
            <StatusBadge boxed tone={incident.status === 'open' ? 'warn' : 'neutral'}>{incident.status}</StatusBadge>
            {severity && <span className="row muted">Highest alert severity <SeverityBadge severity={severity} /></span>}
          </>
        }
        actions={
          <>
            <RefreshButton onClick={data.reload} refreshing={data.refreshing} />
            {incident.run_id && <button className="btn" onClick={() => navigate('reports', incident.run_id)}>View report</button>}
            {incident.status === 'open' && <button className="btn btn-danger" onClick={closeIncident} disabled={Boolean(busy)}>Close incident…</button>}
          </>
        }
      />

      <div className="stack">
        {data.error && <Callout tone="crit">{data.error}</Callout>}
        <AttackFlow incident={incident} run={run} />

        {waiting && tab !== 'response' && (
          <Callout tone="warn" title="A response is waiting for approval" action={<button className="btn btn-sm" onClick={() => setTab('response')}>Review response</button>}>
            Nothing is changed in the lab until an approver decides.
          </Callout>
        )}

        <div className="grid grid-main-side grid-even-top">
          <div className="panel">
            <Tabs
              inset
              active={tab}
              onChange={setTab}
              tabs={[
                { key: 'timeline', label: 'Timeline', count: timeline.length },
                { key: 'alerts', label: 'Contributing alerts', count: incident.alerts.length },
                { key: 'events', label: 'Evidence', count: evidence.data?.length },
                { key: 'response', label: 'Response', count: incident.responses.length },
                { key: 'context', label: 'Details' },
              ]}
            />
            {tab === 'timeline' && (
              <div className="panel-body">
                <IncidentTimeline entries={timeline} onEvidence={openEvidence} />
              </div>
            )}
            {tab === 'alerts' && (
              <DataTable
                rows={incident.alerts}
                rowKey={(a) => a.id}
                onRowClick={(a) => setAlertId(a.id)}
                columns={[
                  { key: 'severity', header: 'Alert severity', render: (a) => <SeverityBadge severity={a.severity} /> },
                  { key: 'rule_id', header: 'Rule', render: (a) => <code>{a.rule_id}</code> },
                  { key: 'title', header: 'Title', wrap: true },
                  { key: 'event_count', header: 'Events', num: true },
                  { key: 'created_at', header: 'Fired', render: (a) => <span className="cell-time">{fmt(a.created_at)}</span> },
                ]}
              />
            )}
            {tab === 'events' && (
              evidence.loading ? <LoadingState compact /> : evidence.error ? <ErrorState compact message={evidence.error} onRetry={evidence.reload} /> : (
                <EventTable events={evidence.data} onOpen={setEventId} pageSize={25} compact footer="The events that caused the alerts. Select one for its raw record." />
              )
            )}
            {tab === 'response' && (
              <div className="bare-panel">
                <ResponsePanel
                  key={`${incident.id}-${incident.status}`}
                  incidentId={incident.id}
                  onChange={data.reload}
                  closed={incident.status === 'closed'}
                />
              </div>
            )}
            {tab === 'context' && (
              <div className="panel-body">
                <KeyValue rows={[
                  ['Incident ID', <code key="i">{incident.id}</code>],
                  ['Correlation key', <code key="c">{incident.correlation_key ?? '—'}</code>],
                  ['Lab', incident.lab_id ? <code key="l">{incident.lab_id}</code> : '—'],
                  ['Scenario', run ? `${run.scenario_id} v${run.scenario_version}` : '—'],
                  ['Run status', run ? <StatusBadge key="s" tone={runStatusTone(run.status)}>{run.status}</StatusBadge> : '—'],
                  ['Run window', run ? `${fmt(run.started_at)} to ${fmt(run.finished_at)}` : '—'],
                ]} />
              </div>
            )}
          </div>

          <Panel title="Risk assessment">
              <div className="stack gap-lg">
                <RiskBreakdown score={incident.risk_score} explanation={incident.risk_explanation} level={incident.risk_level} />
                <RiskHistory key={`${incident.id}-${incident.risk_score}`} incidentId={incident.id} onChange={data.reload} />
              </div>
          </Panel>
        </div>
      </div>

      {alertId && <AlertDetailDrawer alertId={alertId} onClose={() => { setAlertId(null); data.reload() }} />}
      {eventId && <EventDetailDrawer eventId={eventId} onClose={() => setEventId(null)} />}
    </>
  )
}
