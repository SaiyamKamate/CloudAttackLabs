import { useMemo } from 'react'
import { api } from '../api.js'
import { usePlatform } from '../lib/context.js'
import { useApi, useNow } from '../lib/hooks.js'
import { countBy, dayBuckets, groupBy, loadEvents, loadRuns, runOutcome, time, timeBuckets } from '../lib/data.js'
import { auditDetail, highestSeverity, labHealth, runStatusTone } from '../lib/describe.js'
import { fmt, fmtAgo, humanize, shortId } from '../lib/format.js'
import { navigate } from '../lib/router.js'
import { MetricStrip, PageHeader, Panel, RefreshButton } from '../components/ui/Layout.jsx'
import { SeverityBadge, StatusBadge } from '../components/ui/Badges.jsx'
import { EmptyState, ErrorState, SkeletonRows } from '../components/ui/States.jsx'
import { HBarList, Legend, StackedBarChart } from '../components/ui/Charts.jsx'
import DataTable from '../components/ui/DataTable.jsx'
import { SERIES_COLOURS } from '../lib/colours.js'
import { RiskCell } from '../components/domain/RiskBreakdown.jsx'
import HealthStatusPanel from '../components/domain/HealthStatusPanel.jsx'

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
const MAX_DAILY = 60 * 86400e3 // longer histories are drawn in wider buckets
const OUTCOMES = ['completed', 'incomplete', 'failed', 'running']

function ListRow({ onClick, lead, wideLead, title, sub, side }) {
  return (
    <button className={`list-row${wideLead ? ' wide-lead' : ''}`} onClick={onClick}>
      <span>{lead}</span>
      <span>
        <span className="lr-title">{title}</span>
        {sub && <span className="lr-sub">{sub}</span>}
      </span>
      <span className="lr-side">{side}</span>
    </button>
  )
}

const viewAll = (page, label = 'View all') => <a className="panel-link" href={`#/${page}`}>{label}</a>

// The security operations overview. Every figure is counted from backend
// responses; nothing is estimated.
export default function OverviewPage() {
  const { activeLab, labDetail, backend, attention, refreshLabDetail } = usePlatform()
  const now = useNow(30000)
  const data = useApi(async () => {
    const [runs, alerts, incidents, responseAudit, targets] = await Promise.all([
      loadRuns(),
      api.listAlerts(),
      api.listIncidents(),
      api.listAudit({ object_type: 'response_action', limit: 12 }),
      api.listTargets(),
    ])
    // The newest telemetry is the newest run's: events are collected per run.
    const latest = runs[0] ? await loadEvents({ runId: runs[0].id }).catch(() => null) : null
    return { runs, alerts, incidents, responseAudit, targets, latestEvents: latest?.events ?? [] }
  }, [])

  const d = data.data
  const stats = useMemo(() => {
    if (!d) return null
    const alertsByIncident = groupBy(d.alerts, (a) => a.incident_id)
    const incidents = d.incidents
      .map((i) => ({ ...i, alerts: alertsByIncident[i.id] || [], severity: highestSeverity(alertsByIncident[i.id] || []) }))
      .sort((a, b) => time(b.created_at) - time(a.created_at))
    const open = incidents.filter((i) => i.status === 'open')
    return {
      incidents,
      open,
      activeAlerts: open.reduce((sum, i) => sum + i.alerts.length, 0),
      outcomes: countBy(d.runs, (r) => runOutcome(r) ?? 'running'),
      bySeverity: countBy(d.alerts, (a) => a.severity),
    }
  }, [d])

  const buckets = useMemo(() => {
    if (!d?.runs.length) return []
    const span = time(d.runs[0].started_at) - time(d.runs[d.runs.length - 1].started_at)
    const bucketed = span > MAX_DAILY ? timeBuckets : dayBuckets
    return bucketed(d.runs, (r) => r.started_at, (r) => runOutcome(r) ?? 'running')
  }, [d])
  const series = OUTCOMES.filter((s) => buckets.some((b) => b.values[s]))

  const health = labHealth(activeLab, labDetail)
  const metrics = [
    {
      label: 'Lab health', text: true, tone: ['ok', 'warn', 'crit'].includes(health.tone) ? health.tone : undefined,
      value: activeLab ? humanize(health.label) : 'no lab',
      sub: activeLab ? activeLab.name : 'Create a lab to begin',
      onClick: () => navigate('labs'),
    },
    ...runMetrics(stats, d),
    { label: 'Pending approvals', value: attention.loaded ? attention.pending.length : '…', tone: attention.pending.length ? 'warn' : undefined, sub: 'response actions', onClick: () => navigate('responses') },
  ]

  // Open incidents first, then the newest.
  const incidentRows = stats ? [...stats.open, ...stats.incidents.filter((i) => i.status !== 'open')].slice(0, 6) : []

  return (
    <>
      <PageHeader
        title="Security overview"
        subtitle={activeLab
          ? `What was run, what was detected and what still needs a decision. Health is for lab ${activeLab.name}; the other figures cover every lab.`
          : 'No lab yet. Create one to run the first scenario.'}
        actions={<RefreshButton onClick={() => { data.reload(); refreshLabDetail() }} refreshing={data.refreshing} />}
      />

      <div className="stack">
        {data.error && !d ? <Panel><ErrorState message={data.error} onRetry={data.reload} /></Panel> : <MetricStrip items={metrics} />}

        <div className="grid grid-main-side">
          <Panel title="Experiment activity" meta={d?.runs.length ? (buckets[1] && buckets[1].start - buckets[0].start > 90000e3 ? 'Runs over time' : 'Runs per day') : undefined} actions={viewAll('runs', 'All runs')}>
            {!d ? <SkeletonRows rows={4} /> : d.runs.length === 0 ? (
              <EmptyState compact title="No runs yet" message="Run a scenario to see activity here." action={<a className="btn btn-sm" href="#/scenarios">Attack scenarios</a>} />
            ) : (
              <div className="stack">
                <Legend items={series.map((s) => ({ label: humanize(s), colour: SERIES_COLOURS[s], value: stats.outcomes[s] }))} />
                <StackedBarChart buckets={buckets} series={series} height={300} unit="runs" />
              </div>
            )}
          </Panel>
          <Panel title="Environment health" flush actions={viewAll('labs', 'Manage lab')}>
            <HealthStatusPanel lab={activeLab} detail={labDetail} backend={backend} />
          </Panel>
        </div>

        <div className="grid grid-main-side">
          <Panel title="Incidents" meta="Open first" flush actions={viewAll('incidents')}>
            <DataTable
              loading={!d}
              rows={incidentRows}
              rowKey={(i) => i.id}
              onRowClick={(i) => navigate('incidents', i.id)}
              empty={<EmptyState compact title="No incidents yet" message="An incident opens when a detection rule raises an alert." />}
              columns={[
                { key: 'title', header: 'Incident', wrap: true, render: (i) => <span className="cell-title">{i.title}</span> },
                { key: 'status', header: 'Status', render: (i) => <StatusBadge tone={i.status === 'open' ? 'warn' : 'neutral'}>{i.status}</StatusBadge> },
                { key: 'risk', header: 'Incident risk', render: (i) => <RiskCell value={i.risk_score} level={i.risk_level} /> },
                { key: 'severity', header: 'Highest alert', render: (i) => (i.severity ? <SeverityBadge severity={i.severity} /> : <span className="dim">—</span>) },
                { key: 'created_at', header: 'Opened', render: (i) => <span className="cell-time" title={fmt(i.created_at)}>{fmtAgo(i.created_at, now)}</span> },
              ]}
            />
          </Panel>
          <Panel title="Alerts by severity" actions={viewAll('alerts', 'All alerts')}>
            {!d ? <SkeletonRows rows={4} /> : d.alerts.length === 0 ? <EmptyState compact title="No alerts yet" /> : (
              <HBarList
                total={d.alerts.length}
                items={SEVERITIES.filter((s) => s !== 'info' || stats.bySeverity[s]).map((s) => ({
                  key: s, label: <SeverityBadge severity={s} />, value: stats.bySeverity[s] || 0, colour: SERIES_COLOURS[s],
                }))}
              />
            )}
          </Panel>
        </div>

        <div className="grid grid-2">
          <Panel title="Recent runs" flush actions={viewAll('runs')}>
            {!d ? <SkeletonRows /> : d.runs.length === 0 ? <EmptyState compact title="No runs yet" /> : d.runs.slice(0, 5).map((r) => (
              <ListRow
                key={r.id}
                wideLead
                onClick={() => navigate('runs', r.id)}
                lead={<StatusBadge tone={runStatusTone(r.status)}>{r.status}</StatusBadge>}
                title={r.scenario_id}
                sub={`${r.alerts.length ? `${r.alerts.length} alert${r.alerts.length === 1 ? '' : 's'}` : 'No alerts'}, run ${shortId(r.id)}`}
                side={fmtAgo(r.started_at, now)}
              />
            ))}
          </Panel>
          <Panel title="Recent alerts" flush actions={viewAll('alerts')}>
            {!d ? <SkeletonRows /> : d.alerts.length === 0 ? <EmptyState compact title="No alerts yet" /> : (
              [...d.alerts].sort((a, b) => time(b.created_at) - time(a.created_at)).slice(0, 5).map((a) => (
                <ListRow
                  key={a.id}
                  onClick={() => navigate('alerts', a.id)}
                  lead={<SeverityBadge severity={a.severity} />}
                  title={a.title}
                  sub={`${a.rule_id}, ${a.event_count} event${a.event_count === 1 ? '' : 's'}`}
                  side={fmtAgo(a.created_at, now)}
                />
              ))
            )}
          </Panel>
          <Panel title="Latest security events" meta={d?.runs[0] ? `From run ${shortId(d.runs[0].id)}` : undefined} flush actions={viewAll('events', 'Event explorer')}>
            {!d ? <SkeletonRows /> : d.latestEvents.length === 0 ? <EmptyState compact title="No events from the latest run" /> : (
              d.latestEvents.slice(-5).reverse().map((e) => (
                <ListRow
                  key={e.event_id}
                  onClick={() => navigate('runs', e.run_id)}
                  lead={<SeverityBadge severity={e.severity} />}
                  title={e.message}
                  sub={`${humanize(e.event_type)}, from ${e.source}`}
                  side={fmtAgo(e.timestamp, now)}
                />
              ))
            )}
          </Panel>
          <Panel title="Response activity" flush actions={viewAll('responses', 'Response Center')}>
            {!d ? <SkeletonRows /> : d.responseAudit.length === 0 ? <EmptyState compact title="No response activity yet" /> : (
              d.responseAudit.slice(0, 5).map((row) => (
                <ListRow
                  key={row.id}
                  wideLead
                  onClick={() => navigate('responses')}
                  lead={<span className="cap">{humanize(row.action.replace('response.', ''))}</span>}
                  title={<span className="cap">{auditDetail(row) || humanize(row.action)}</span>}
                  sub={`Response ${shortId(row.object_id)}, by ${row.actor}`}
                  side={fmtAgo(row.timestamp, now)}
                />
              ))
            )}
          </Panel>
        </div>

        <Panel title="Registered targets" meta="Applications that run outside the lab" flush actions={viewAll('targets', 'Target Management')}>
          <DataTable
            loading={!d}
            rows={d?.targets ?? []}
            rowKey={(t) => t.id}
            onRowClick={() => navigate('targets')}
            empty={<EmptyState compact title="No registered targets" message="Scenarios run against the local Docker lab." />}
            columns={[
              { key: 'name', header: 'Target', render: (t) => <span className="cell-title">{t.name}</span> },
              { key: 'url', header: 'URL', render: (t) => <span className="mono">{t.base_url}</span> },
              {
                key: 'health', header: 'Last health check', render: (t) => (
                  <span className="row nowrap-row">
                    <StatusBadge tone={t.health_status === 'healthy' ? 'ok' : t.health_status ? 'crit' : 'neutral'}>{t.health_status ?? 'not checked'}</StatusBadge>
                    {t.last_health_at && <span className="cell-sub">{fmtAgo(t.last_health_at, now)}</span>}
                  </span>
                ),
              },
              { key: 'connection', header: 'Connection', render: (t) => <StatusBadge tone={t.status === 'verified' ? 'ok' : 'neutral'}>{t.status === 'verified' ? 'verified' : 'not verified'}</StatusBadge> },
              { key: 'auth', header: 'Authorization', render: (t) => <StatusBadge tone={t.active_authorization ? 'ok' : 'neutral'}>{t.active_authorization ? 'active' : 'none active'}</StatusBadge> },
            ]}
          />
        </Panel>
      </div>
    </>
  )
}

function runMetrics(stats, d) {
  const links = { runs: () => navigate('runs'), alerts: () => navigate('alerts'), incidents: () => navigate('incidents') }
  if (!stats) {
    return ['Experiment runs', 'Successful', 'Failed or incomplete', 'Active alerts', 'Open incidents'].map((label) => ({ label, value: '…' }))
  }
  const { completed = 0, failed = 0, incomplete = 0, running = 0 } = stats.outcomes
  return [
    { label: 'Experiment runs', value: d.runs.length, sub: running ? `${running} in progress` : 'none in progress', onClick: links.runs },
    { label: 'Successful', value: completed, sub: d.runs.length ? `${Math.round((completed / d.runs.length) * 100)}% of all runs` : undefined },
    { label: 'Failed or incomplete', value: failed + incomplete, sub: `${failed} failed, ${incomplete} incomplete` },
    { label: 'Active alerts', value: stats.activeAlerts, sub: `on open incidents, of ${d.alerts.length}`, onClick: links.alerts },
    { label: 'Open incidents', value: stats.open.length, tone: stats.open.length ? 'warn' : undefined, sub: `of ${stats.incidents.length} in total`, onClick: links.incidents },
  ]
}
