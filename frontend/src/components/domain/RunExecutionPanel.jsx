import { LoaderCircle } from 'lucide-react'
import { runStatusTone, verificationText } from '../../lib/describe.js'
import { fmt, fmtDuration, secondsBetween, shortId } from '../../lib/format.js'
import { TERMINAL_RUN, runOutcome } from '../../lib/data.js'
import { Callout, JsonBlock, KeyValue } from '../ui/Layout.jsx'
import { StatusBadge } from '../ui/Badges.jsx'
import Steps from '../ui/Steps.jsx'

const ORDER = ['pending', 'running', 'finished', 'cleaned_up']

function runSteps(run) {
  const current = run.status === 'cleaned_up' ? 3 : TERMINAL_RUN.includes(run.status) ? 2 : ORDER.indexOf(run.status)
  const outcome = runOutcome(run)
  return [
    { name: 'Started', state: current > 0 ? 'done' : 'active', value: current > 0 ? 'accepted' : 'pending' },
    { name: 'Scenario', state: current > 1 ? 'done' : current === 1 ? 'active' : 'none', value: current > 1 ? 'ended' : current === 1 ? 'running' : 'waiting' },
    {
      name: 'Result',
      state: { completed: 'done', incomplete: 'warn', failed: 'fail' }[outcome] ?? 'none',
      value: outcome ?? 'waiting',
    },
    { name: 'Cleanup', state: current === 3 ? 'done' : 'none', value: current === 3 ? 'done' : 'not run' },
  ]
}

// The state of one run as GET /runs/{id} reports it, with Cleanup and View report.
// `cleanupBlockedBy` is another active run in the same lab, if any. `inReport`
// leaves out what the report around it already shows.
export default function RunExecutionPanel({ run, busy, onCleanup, onReport, cleanupBlockedBy, inReport = false }) {
  const running = !TERMINAL_RUN.includes(run.status)
  const verification = run.summary?.verification
  const summary = run.summary ? Object.fromEntries(Object.entries(run.summary).filter(([k]) => k !== 'verification')) : null

  return (
    <div className="stack">
      {!inReport && <div className="row-between">
        <div className="row">
          <span className="strong">{run.scenario_id}</span>
          <StatusBadge tone={runStatusTone(run.status)}>{run.status}</StatusBadge>
          {running && <LoaderCircle size={14} className="spin dim" />}
        </div>
        <span className="dim mono" title={run.id}>{shortId(run.id)}</span>
      </div>}

      <Steps steps={runSteps(run)} small />
      {running && <div className="progress" role="progressbar" aria-label="Run in progress" />}

      {!inReport && <KeyValue rows={[
        ['Started', fmt(run.started_at)],
        ['Finished', fmt(run.finished_at)],
        ['Duration', fmtDuration(secondsBetween(run.started_at, run.finished_at))],
        ['Scenario version', run.scenario_version],
      ]} />}

      {run.error && (
        <Callout tone={run.error.startsWith('Run incomplete') ? 'warn' : 'crit'}>
          {run.error.startsWith('Run incomplete') ? run.error : `Run error: ${run.error}`}
        </Callout>
      )}
      {verification && <Callout tone={verification.passed ? 'ok' : 'crit'}>{verificationText(verification)}</Callout>}

      {!inReport && summary && Object.keys(summary).length > 0 && (
        <details className="details">
          <summary>What the script reported</summary>
          <JsonBlock value={summary} maxHeight={240} />
        </details>
      )}

      <div className="row">
        {!running && onReport && <button className="btn btn-primary" onClick={onReport}>View report</button>}
        <button className="btn" onClick={onCleanup} disabled={Boolean(busy) || running || Boolean(cleanupBlockedBy)}>
          {run.status === 'cleaned_up' ? 'Clean up again' : 'Clean up'}
        </button>
        {cleanupBlockedBy && (
          <span className="small muted fill">
            Cleanup resets the lab’s target, so it waits until run {cleanupBlockedBy.scenario_id} ({cleanupBlockedBy.status}) ends.
          </span>
        )}
      </div>
    </div>
  )
}
