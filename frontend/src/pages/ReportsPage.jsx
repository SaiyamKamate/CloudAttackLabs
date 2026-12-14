import { useMemo } from 'react'
import { api } from '../api.js'
import { useApi } from '../lib/hooks.js'
import { TERMINAL_RUN, cleanupOutcome, countBy, detectionOutcome, groupBy, loadRuns, runOutcome } from '../lib/data.js'
import { runStatusTone } from '../lib/describe.js'
import { fmt, fmtDuration, secondsBetween, shortId } from '../lib/format.js'
import { navigate } from '../lib/router.js'
import { MetricStrip, PageHeader, Panel, RefreshButton } from '../components/ui/Layout.jsx'
import { StatusBadge } from '../components/ui/Badges.jsx'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States.jsx'
import { HBarList, Legend, SplitBarList } from '../components/ui/Charts.jsx'
import { SERIES_COLOURS } from '../lib/colours.js'
import DataTable from '../components/ui/DataTable.jsx'
import ReportPage from './ReportPage.jsx'

export default function ReportsPage({ selectedId }) {
  if (selectedId) return <ReportPage runId={selectedId} onClose={() => navigate('reports')} />
  return <ReportsOverview />
}

const OUTCOMES = ['completed', 'incomplete', 'failed']

function mean(values) {
  const known = values.filter((v) => v !== null && v !== undefined)
  return known.length ? known.reduce((a, b) => a + b, 0) / known.length : null
}

// Analytics over every recorded run. All numbers are counted from runs,
// alerts and cleanup records the backend returned.
function ReportsOverview() {
  const data = useApi(() => Promise.all([loadRuns(), api.listScenarios()]), [])
  const [runs, scenarios] = data.data ?? [[], []]

  const perScenario = useMemo(() => {
    const byScenario = groupBy(runs, (r) => r.scenario_id)
    const types = Object.fromEntries(scenarios.map((s) => [s.id, s]))
    return Object.entries(byScenario).map(([id, list]) => {
      const finished = list.filter((r) => TERMINAL_RUN.includes(r.status))
      const observation = types[id]?.type === 'observation'
      const withAlerts = finished.filter((r) => r.alerts.length > 0).length
      const outcomes = countBy(finished, runOutcome)
      const verifications = finished.map((r) => r.summary?.verification).filter(Boolean)
      return {
        id,
        name: types[id]?.name ?? id,
        observation,
        total: list.length,
        outcomes: Object.fromEntries(OUTCOMES.map((o) => [o, outcomes[o] || 0])),
        finished: finished.length,
        withAlerts,
        alerts: finished.reduce((sum, r) => sum + r.alerts.length, 0),
        verificationPassed: verifications.filter((v) => v.passed).length,
        verificationTotal: verifications.length,
        cleaned: list.filter((r) => cleanupOutcome(r).label === 'cleaned up').length,
        meanDuration: mean(finished.map((r) => secondsBetween(r.started_at, r.finished_at))),
      }
    }).sort((a, b) => b.total - a.total)
  }, [runs, scenarios])

  const observationIds = new Set(scenarios.filter((s) => s.type === 'observation').map((s) => s.id))
  const attackRuns = runs.filter((r) => !observationIds.has(r.scenario_id) && TERMINAL_RUN.includes(r.status))
  const detected = attackRuns.filter((r) => r.alerts.length > 0).length
  const observationRuns = runs.filter((r) => observationIds.has(r.scenario_id) && TERMINAL_RUN.includes(r.status))
  const falsePositives = observationRuns.reduce((sum, r) => sum + r.alerts.length, 0)

  if (data.loading) return <><PageHeader title="Reports & Analytics" /><LoadingState label="Loading run history…" /></>
  if (!data.data) return <><PageHeader title="Reports & Analytics" /><Panel><ErrorState message={data.error} onRetry={data.reload} /></Panel></>

  return (
    <>
      <PageHeader
        title="Reports & Analytics"
        subtitle="Results across every recorded run. Open a run to read its full report or download it as JSON."
        actions={<RefreshButton onClick={data.reload} refreshing={data.refreshing} />}
      />
      <div className="stack">
        <MetricStrip items={[
          { label: 'Recorded runs', value: runs.length, sub: `${perScenario.length} scenario${perScenario.length === 1 ? '' : 's'}` },
          {
            label: 'Attack runs detected',
            value: attackRuns.length ? `${detected} of ${attackRuns.length}` : '—',
            sub: attackRuns.length ? `${Math.round((detected / attackRuns.length) * 100)}% of finished attack runs raised an alert` : 'no finished attack runs',
          },
          {
            label: 'False positives',
            value: observationRuns.length ? falsePositives : '—',
            tone: falsePositives ? 'warn' : undefined,
            sub: observationRuns.length ? `in ${observationRuns.length} baseline run${observationRuns.length === 1 ? '' : 's'} with no attack` : 'no finished baseline runs',
          },
          { label: 'Runs cleaned up', value: runs.filter((r) => cleanupOutcome(r).label === 'cleaned up').length, sub: 'successful cleanup recorded' },
        ]} />

        <div className="grid grid-2">
          <Panel title="How runs ended, by scenario">
            {perScenario.length === 0 ? <EmptyState compact title="No runs yet" /> : (
              <div className="stack">
                <Legend items={OUTCOMES.map((o) => ({ label: o, colour: SERIES_COLOURS[o], value: perScenario.reduce((sum, s) => sum + s.outcomes[o], 0) }))} />
                <SplitBarList series={OUTCOMES} rows={perScenario.map((s) => ({ key: s.id, label: s.name, total: s.total, values: s.outcomes }))} />
                <div className="small dim">Each bar is one scenario’s runs; the number is how many there were.</div>
              </div>
            )}
          </Panel>
          <Panel title="Alerts raised, by scenario">
            {perScenario.length === 0 ? <EmptyState compact title="No runs yet" /> : (
              <div className="stack">
                {perScenario.some((s) => s.observation) && (
                  <Legend items={[
                    { label: 'Attack scenario', colour: 'var(--accent)' },
                    { label: 'No attack: every alert is a false positive', colour: 'var(--status-warn)' },
                  ]} />
                )}
                <HBarList items={perScenario.map((s) => ({ key: s.id, label: s.name, title: s.id, value: s.alerts, colour: s.observation ? 'var(--status-warn)' : 'var(--accent)' }))} />
              </div>
            )}
          </Panel>
        </div>

        <Panel title="Scenario results" flush>
          <DataTable
            rows={perScenario}
            rowKey={(s) => s.id}
            columns={[
              { key: 'name', header: 'Scenario', wrap: true, render: (s) => <><div className="cell-title">{s.name}</div><div className="cell-sub mono">{s.id}</div></> },
              { key: 'total', header: 'Runs', num: true },
              { key: 'completed', header: 'Completed', num: true, render: (s) => s.outcomes.completed },
              { key: 'incomplete', header: 'Incomplete', num: true, render: (s) => s.outcomes.incomplete },
              { key: 'failed', header: 'Failed', num: true, render: (s) => s.outcomes.failed },
              {
                key: 'detection',
                header: 'Detection',
                render: (s) => s.observation
                  ? <span>{s.alerts} false positive{s.alerts === 1 ? '' : 's'}</span>
                  : <span>{s.withAlerts} of {s.finished} runs</span>,
              },
              { key: 'verification', header: 'Post-run verification', render: (s) => (s.verificationTotal ? `${s.verificationPassed} of ${s.verificationTotal} passed` : <span className="dim">not defined</span>) },
              { key: 'cleaned', header: 'Cleaned up', num: true },
              { key: 'duration', header: 'Mean duration', num: true, render: (s) => fmtDuration(s.meanDuration) },
            ]}
            footer="Completed, incomplete and failed are how a run ended, whether or not it was cleaned up afterwards."
          />
        </Panel>

        <Panel title="Run reports" flush meta={runs.length}>
          <DataTable
            rows={runs}
            rowKey={(r) => r.id}
            onRowClick={(r) => navigate('reports', r.id)}
            initialSort={{ key: 'started', dir: 'desc' }}
            pageSize={25}
            columns={[
              { key: 'id', header: 'Run', render: (r) => <span className="mono">{shortId(r.id)}</span> },
              { key: 'scenario', header: 'Scenario', render: (r) => <span className="cell-title">{r.scenario_id}</span>, sortValue: (r) => r.scenario_id },
              { key: 'started', header: 'Started', render: (r) => <span className="cell-time">{fmt(r.started_at)}</span>, sortValue: (r) => r.started_at },
              { key: 'status', header: 'Status', render: (r) => <StatusBadge tone={runStatusTone(r.status)}>{r.status}</StatusBadge> },
              { key: 'detection', header: 'Detection', render: (r) => { const d = detectionOutcome(r, observationIds.has(r.scenario_id)); return <StatusBadge tone={d.tone}>{d.label}</StatusBadge> } },
              { key: 'verification', header: 'Verification', render: (r) => r.summary?.verification ? <StatusBadge tone={r.summary.verification.passed ? 'ok' : 'crit'}>{r.summary.verification.passed ? 'passed' : 'failed'}</StatusBadge> : <span className="dim">—</span> },
              { key: 'cleanup', header: 'Cleanup', render: (r) => { const c = cleanupOutcome(r); return <StatusBadge tone={c.tone}>{c.label}</StatusBadge> } },
            ]}
            footer="Select a run to open its report. Reports can be downloaded as JSON, the exact API response; PDF and CSV export are not available."
          />
        </Panel>
      </div>
    </>
  )
}
