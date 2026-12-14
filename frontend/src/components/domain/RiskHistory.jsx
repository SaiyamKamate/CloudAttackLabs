import { api } from '../../api.js'
import { useAuth } from '../../lib/context.js'
import { useApi, useWidth } from '../../lib/hooks.js'
import { useAction } from '../../lib/useAction.js'
import { riskLevelTone } from '../../lib/describe.js'
import { fmt, humanize } from '../../lib/format.js'
import { RiskLevel } from '../ui/Badges.jsx'
import { SectionTitle } from '../ui/Layout.jsx'
import { ErrorState, LoadingState } from '../ui/States.jsx'

const TRIGGERS = {
  new_alert: 'New alert',
  response_verified: 'Response verified',
  response_reverted: 'Response reverted',
  response_rolled_back: 'Response rolled back',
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
      <SectionTitle right={
        <button className="btn btn-sm" onClick={reassess} disabled={Boolean(busy) || !can('operator')}
          title={can('operator') ? 'Assess this incident again with the current risk model' : 'Needs the operator role'}>
          Reassess
        </button>
      }>Score history</SectionTitle>
      {history.length === 0 ? (
        <div className="muted">No assessment is recorded for this incident yet.</div>
      ) : (
        <>
          <RiskTrend history={history} />
          <div className="table-wrap boxed">
            <table className="table compact">
              <thead>
                <tr><th className="num">Score</th><th>Level</th><th>Why it was assessed</th></tr>
              </thead>
              <tbody>
                {[...history].reverse().map((row) => (
                  <tr key={row.id} title={row.explanation}>
                    <td className="num">
                      <span className="strong">{row.score}</span>
                      {row.previous_score !== null && row.previous_score !== row.score && (
                        <span className={`small ${row.score > row.previous_score ? 'delta-up' : 'delta-down'}`}>
                          {' '}{row.score > row.previous_score ? `+${row.score - row.previous_score}` : `−${row.previous_score - row.score}`}
                        </span>
                      )}
                    </td>
                    <td><RiskLevel level={row.level} tone={riskLevelTone(row.level, row.score)} suffix="" /></td>
                    <td className="flow">
                      <span className="cap">{TRIGGERS[row.trigger] ?? humanize(row.trigger)}</span>
                      <div className="cell-sub">{fmt(row.assessed_at)} by {row.actor}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="small dim">
            Hover a row for that assessment’s full explanation.{risk.data?.model_version ? ` Current model: ${risk.data.model_version}.` : ''} A model
            named “legacy” marks a score from before the history existed.
          </div>
        </>
      )}
    </div>
  )
}

// A line of the score (0-100) over the assessments, oldest on the left, with the
// level thresholds as gridlines.
function RiskTrend({ history }) {
  const [boxRef, width] = useWidth(320)
  if (history.length < 2) return null
  const height = 104
  const pad = { top: 8, right: 8, bottom: 8, left: 28 }
  const x = (i) => pad.left + 6 + (i * (width - pad.left - pad.right - 12)) / (history.length - 1)
  const y = (score) => pad.top + ((100 - score) * (height - pad.top - pad.bottom)) / 100
  const last = history[history.length - 1]
  return (
    <div className="chart-box" ref={boxRef}>
      <svg className="chart" width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img"
        aria-label={`Risk score over ${history.length} assessments, from ${history[0].score} to ${last.score}`}>
        {[0, 25, 50, 75, 100].map((line) => (
          <g key={line}>
            <line x1={pad.left} x2={width - pad.right} y1={y(line)} y2={y(line)} className="gridline" />
            {line !== 25 && line !== 75 && <text x={pad.left - 6} y={y(line) + 4} textAnchor="end">{line}</text>}
          </g>
        ))}
        <polyline points={history.map((row, i) => `${x(i)},${y(row.score)}`).join(' ')} className="risk-trend-line" />
        {history.map((row, i) => (
          <circle key={row.id} cx={x(i)} cy={y(row.score)} r={5} className={`risk-trend-dot ${riskLevelTone(row.level, row.score)}`}>
            <title>{`${fmt(row.assessed_at)}: ${row.score} (${row.level})`}</title>
          </circle>
        ))}
      </svg>
    </div>
  )
}
