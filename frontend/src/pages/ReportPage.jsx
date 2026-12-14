import { Download } from 'lucide-react'
import { api } from '../api.js'
import { useApi } from '../lib/hooks.js'
import { responseResult, responseStatusTone, riskLevelTone, riskTone, runStatusTone } from '../lib/describe.js'
import { fmt, humanize, score } from '../lib/format.js'
import { href } from '../lib/router.js'
import { Callout, JsonBlock, KeyValue, PageHeader, Panel } from '../components/ui/Layout.jsx'
import { RiskLevel, SeverityBadge, StatusBadge } from '../components/ui/Badges.jsx'
import { ErrorState, LoadingState } from '../components/ui/States.jsx'

// The report for one run (GET /runs/{id}/report), laid out for reading, with
// a JSON download of exactly what the API returned.
export default function ReportPage({ runId, onClose, children }) {
  const state = useApi(() => api.getRunReport(runId), [runId])
  const report = state.data

  function download() {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `report-${report.scenario.id}-${report.run.id}.json`
    link.click()
    URL.revokeObjectURL(url)
  }

  const back = { label: 'Back', onClick: onClose }

  if (state.loading) return <LoadingState label="Loading report…" />
  if (!report) return <><PageHeader back={back} title="Run report" /><Panel><ErrorState message={state.error} onRetry={state.reload} /></Panel></>

  const { lab, scenario, run, telemetry, cleanup } = report
  const verification = report.post_run_verification

  return (
    <>
      <PageHeader
        back={back}
        title={scenario.name ?? scenario.id}
        subtitle={<>Report for run <span className="mono">{run.id}</span>, generated {fmt(report.generated_at)} (format {report.report_version})</>}
        status={<StatusBadge boxed tone={runStatusTone(run.status)}>{run.status}</StatusBadge>}
        actions={<button className="btn btn-primary" onClick={download}><Download size={14} /> Download JSON</button>}
      />

      <div className="stack">
        {children}
        <div className="grid grid-2">
          <Panel title="Lab and scenario">
            <KeyValue rows={[
              ['Lab', lab ? `${lab.name} (${lab.environment}, target ${lab.target}, now ${lab.status})` : '—'],
              ['Scenario', <span key="s"><a href={href('scenarios', scenario.id)}>{scenario.id}</a>, version {scenario.version}</span>],
              ['Category', scenario.category ? humanize(scenario.category) : '—'],
              ['Description', scenario.description ?? 'The scenario definition is no longer available.'],
            ]} />
          </Panel>
          <Panel title="Run">
            <KeyValue rows={[
              ['Run ID', <code key="id">{run.id}</code>],
              ['Status', <StatusBadge key="st" tone={runStatusTone(run.status)}>{run.status}</StatusBadge>],
              ['Started', fmt(run.started_at)],
              ['Finished', fmt(run.finished_at)],
              ['Duration', run.duration_seconds === null ? '—' : `${run.duration_seconds} s`],
              ['Parameters', <code key="p">{JSON.stringify(run.parameters)}</code>],
              ['Error or reason it is not completed', run.error ?? 'none'],
            ]} />
          </Panel>
        </div>

        <Panel title="What the script reported">
          {report.script_summary
            ? <KeyValue rows={Object.entries(report.script_summary).map(([key, value]) => [key, typeof value === 'object' ? <code key={key}>{JSON.stringify(value)}</code> : String(value)])} />
            : <div className="muted">The script left no summary.</div>}
        </Panel>

        <Panel title="Telemetry: expected and collected" flush>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Source</th><th>Event type</th><th className="num">Expected at least</th><th className="num">Collected</th><th>Met</th></tr></thead>
              <tbody>
                {telemetry.expected.map((row) => (
                  <tr key={row.source + row.event_type}>
                    <td>{row.source}</td><td><code>{row.event_type}</code></td>
                    <td className="num">{row.expected_min_count}</td><td className="num">{row.collected_count}</td>
                    <td><StatusBadge tone={row.met ? 'ok' : 'crit'}>{row.met ? 'yes' : 'no'}</StatusBadge></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="table-footer"><span>
            {telemetry.collected_total} event(s) collected in total:{' '}
            {telemetry.collected_by_type.map((row) => `${row.count} ${row.event_type}`).join(', ') || 'none'}.
          </span></div>
        </Panel>

        <Panel title="Alerts and detection latency" flush>
          <div className="panel-body" style={{ paddingBottom: 8 }}>
            {report.detection && report.detection.rule && (
              <p>Rule <code>{report.detection.rule}</code>: {report.detection.threshold} events within {report.detection.window_seconds} seconds.</p>
            )}
            {report.detection && !report.detection.rule && (
              <p>
                Observation run, checked against every rule:{' '}
                {(report.detection.rules || []).map((r) => `${r.rule} (${r.threshold} in ${r.window_seconds} s)`).join(', ')}.
                Any alert here was raised by traffic the platform did not send.
              </p>
            )}
            {report.alerts.length === 0 && <p className="muted">No alert was raised.</p>}
          </div>
          {report.alerts.length > 0 && (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr><th>Rule</th><th>Alert severity</th><th className="num">Events</th><th>Threshold crossed</th><th>Alert raised</th><th className="num">Threshold to alert</th></tr>
                </thead>
                <tbody>
                  {report.alerts.map((a) => (
                    <tr key={a.id}>
                      <td><a href={href('alerts', a.id)}><code>{a.rule_id}</code></a></td><td><SeverityBadge severity={a.severity} /></td>
                      <td className="num">{a.event_count}</td>
                      <td className="cell-time">{fmt(a.threshold_crossed_at)}</td><td className="cell-time">{fmt(a.created_at)}</td>
                      <td className="num">{a.detection_latency_seconds === null ? '—' : `${a.detection_latency_seconds} s`}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="table-footer">
            “Threshold to alert” is the time from the event that crossed the threshold to the alert. Detection runs once,
            when the scenario’s script ends (or an observation ends), so it mostly measures how much of the run was left
            after the threshold was crossed.
          </div>
        </Panel>

        <Panel title="Incident and risk score">
          {report.incidents.length === 0 && <div className="muted">No incident was opened.</div>}
          <div className="stack-sm">
            {report.incidents.map((incident) => (
              <div key={incident.id} className="stack-sm">
                <div className="row gap-lg">
                  <a href={href('incidents', incident.id)} className="strong">{incident.title}</a>
                  <StatusBadge tone={incident.status === 'open' ? 'warn' : 'neutral'}>{incident.status}</StatusBadge>
                  <span>{incident.alert_ids.length} alert{incident.alert_ids.length === 1 ? '' : 's'}</span>
                  <span className="row">
                    <b>{score(incident.risk_score)}</b>
                    {incident.risk_score !== null && incident.risk_score !== undefined && (
                      <RiskLevel level={incident.risk_level ?? riskTone(incident.risk_score)} tone={riskLevelTone(incident.risk_level, incident.risk_score)} />
                    )}
                  </span>
                </div>
                {incident.risk_explanation && <div className="pre-line muted">{incident.risk_explanation}</div>}
              </div>
            ))}
          </div>
        </Panel>

        <Panel title="Response and verification">
          {report.responses.length === 0 && <div className="muted">No response action was requested.</div>}
          <div className="stack">
            {report.responses.map((r) => (
              <KeyValue key={r.id} rows={[
                ['Action', <span key="a"><code>{r.action}</code> <code>{JSON.stringify(r.parameters)}</code></span>],
                ['Status', <StatusBadge key="s" tone={responseStatusTone(r.status)}>{r.status}</StatusBadge>],
                ['Requested', fmt(r.requested_at)],
                ['Decided', r.decided_at ? `${fmt(r.decided_at)} by ${r.decided_by}` : '—'],
                ['Executed', fmt(r.executed_at)],
                ['Verified', fmt(r.verified_at)],
                ['Verification result', responseResult(r.verification_result)],
              ]} />
            ))}
          </div>
          {verification && (
            <div className="mt-8">
              <Callout tone={verification.passed ? 'ok' : 'crit'}>
                Post-run check <code>{verification.check}</code>: {verification.passed ? 'passed' : 'FAILED'}
                {verification.received?.status ? ` (the target answered ${verification.received.status})` : ''}
                {verification.error ? ` (${verification.error})` : ''}.
              </Callout>
            </div>
          )}
        </Panel>

        <Panel title="Cleanup" meta={<StatusBadge tone={cleanup.status === 'done' ? 'ok' : cleanup.status === 'partial' ? 'warn' : 'neutral'}>{cleanup.status}</StatusBadge>}>
          {cleanup.runs.length === 0 && <div className="muted">No cleanup has run for this run.</div>}
          {cleanup.runs.map((c, index) => (
            <p key={index}>
              {fmt(c.time)} ({c.trigger}): steps done: {c.steps_done.join(', ') || 'none'}
              {Object.keys(c.steps_failed).length > 0 && `; steps failed: ${Object.keys(c.steps_failed).join(', ')}`}
              {c.responses_reverted.length > 0 && `; ${c.responses_reverted.length} response(s) reverted`}.
            </p>
          ))}
        </Panel>

        <details className="details">
          <summary>Raw report JSON</summary>
          <JsonBlock value={report} maxHeight={520} />
        </details>
      </div>
    </>
  )
}
