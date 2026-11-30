import { RefreshCw } from 'lucide-react'
import { api } from '../../api.js'
import { useAuth } from '../../lib/context.js'
import { useApi } from '../../lib/hooks.js'
import { useAction } from '../../lib/useAction.js'
import { riskLevelTone } from '../../lib/describe.js'
import { fmt, humanize } from '../../lib/format.js'
import { ErrorState, LoadingState } from '../ui/States.jsx'

const TRIGGERS = {
  new_alert: 'New alert',
  response_verified: 'Response verified',
  response_reverted: 'Response reverted',
  manual: 'Reassessed by hand',
  model_changed: 'Model changed',
  migrated: 'Score from before history',
}

// An incident's risk history from GET /incidents/{id}/risk: a trend line of the
// score over every assessment, the assessments themselves, and Reassess.
export default function RiskHistory({ incidentId, onChange }) {
  const risk = useApi(() => api.getIncidentRisk(incidentId), [incidentId])
  const { can } = useAuth()
  const [busy, run] = useAction()

  async function reassess() {
    const outcome = await run('Reassess risk', () => api.reassessIncidentRisk(incidentId), {
      success: (r) => `Risk reassessed: ${r.score} (${r.level})`,
    })
    if (outcome.ok) {
      risk.setData(outcome.result)
      onChange?.()
    }
  }

  if (risk.loading) return <LoadingState compact />
  if (risk.error && !risk.data) return <ErrorState compact message={risk.error} onRetry={risk.reload} />
  const history = risk.data?.history ?? []

  return (
    <div className="stack-sm">
      <div className="row-between">
        <span className="small" style={{ fontWeight: 600 }}>
          History{risk.data?.model_version ? <span className="dim"> · model {risk.data.model_version}</span> : null}
        </span>
        <button className="btn btn-sm" onClick={reassess} disabled={Boolean(busy) || !can('operator')}
          title={can('operator') ? 'Assess this incident again with the current risk model' : 'Needs the operator role'}>
          <RefreshCw size={13} /> Reassess
        </button>
      </div>
      {history.length === 0 ? (
        <div className="small muted">No assessment is recorded for this incident yet.</div>
      ) : (
        <>
          <RiskTrend history={history} />
          <table className="risk-history">
            <thead>
              <tr><th>When</th><th>Why</th><th>By</th><th className="num">Score</th><th>Level</th></tr>
            </thead>
            <tbody>
              {[...history].reverse().map((row) => (
                <tr key={row.id} title={row.explanation}>
                  <td className="nowrap">{fmt(row.assessed_at)}</td>
                  <td>{TRIGGERS[row.trigger] ?? humanize(row.trigger)}</td>
                  <td>{row.actor}</td>
                  <td className="num nowrap">
                    {row.score}
                    {row.previous_score !== null && row.previous_score !== row.score && (
                      <span className={`dim small ${row.score > row.previous_score ? 'risk-up' : 'risk-down'}`}>
                        {' '}{row.score > row.previous_score ? '+' : ''}{row.score - row.previous_score}
                      </span>
                    )}
                  </td>
                  <td><span className={`risk-level ${riskLevelTone(row.level, row.score)}`}>{row.level}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="small dim">Hover a row for that assessment's full explanation. Model "legacy" marks a score from before the risk history existed.</div>
        </>
      )}
    </div>
  )
}

// A small step line of the score (0-100) over the assessments, oldest on the left.
function RiskTrend({ history }) {
  if (history.length < 2) return null
  const width = 280
  const height = 64
  const pad = 4
  const x = (i) => pad + (i * (width - 2 * pad)) / (history.length - 1)
  const y = (score) => pad + ((100 - score) * (height - 2 * pad)) / 100
  const points = history.map((row, i) => `${x(i)},${y(row.score)}`).join(' ')
  const last = history[history.length - 1]
  return (
    <svg className="risk-trend" viewBox={`0 0 ${width} ${height}`} role="img"
      aria-label={`Risk score over ${history.length} assessments, from ${history[0].score} to ${last.score}`}>
      {[25, 50, 75].map((line) => (
        <line key={line} x1={pad} x2={width - pad} y1={y(line)} y2={y(line)} className="risk-trend-grid" />
      ))}
      <polyline points={points} className={`risk-trend-line ${riskLevelTone(last.level, last.score)}`} />
      {history.map((row, i) => (
        <circle key={row.id} cx={x(i)} cy={y(row.score)} r={2.5} className={`risk-trend-dot ${riskLevelTone(row.level, row.score)}`}>
          <title>{`${fmt(row.assessed_at)}: ${row.score} (${row.level})`}</title>
        </circle>
      ))}
    </svg>
  )
}
