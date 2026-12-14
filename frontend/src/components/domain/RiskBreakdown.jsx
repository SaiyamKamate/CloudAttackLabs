import { parseRisk, riskLevelTone, riskTone } from '../../lib/describe.js'
import { RiskLevel } from '../ui/Badges.jsx'

// Where each level starts, as riskTone() in lib/describe.js reads a score.
const LEVELS = [{ from: 25, name: 'Medium' }, { from: 50, name: 'High' }, { from: 75, name: 'Critical' }]

// A short score for tables: the number, its bar and its level in words.
export function RiskCell({ value, level }) {
  if (value === null || value === undefined) return <span className="dim">Not scored</span>
  const tone = riskLevelTone(level, value)
  return (
    <span className="risk-cell">
      <span className="strong num-text" style={{ textAlign: 'right' }}>{value}</span>
      <span className="risk-track"><span className={`risk-fill ${tone}`} style={{ width: `${value}%` }} /></span>
      <RiskLevel level={level ?? tone} tone={tone} suffix="" />
    </span>
  )
}

// The backend's risk score and its explanation, split into the factors the
// backend itself listed ("+40: the highest alert severity is medium."), with the
// level from the risk model when the backend gives one.
export default function RiskBreakdown({ score, explanation, level }) {
  if (score === null || score === undefined) {
    return <div className="muted">This incident was created before risk scoring existed, so it has no score.</div>
  }
  const { factors, notes } = parseRisk(explanation)
  const tone = level ? riskLevelTone(level, score) : riskTone(score)

  return (
    <div className="stack">
      <div className="stack-sm">
        <div className="risk-head">
          <span className="risk-score">{score}<small> / 100</small></span>
          <RiskLevel level={level ?? tone} tone={tone} />
        </div>
        <div className="risk-scale">
          <div className="risk-track"><span className={`risk-fill ${tone}`} style={{ width: `${score}%` }} /></div>
          {LEVELS.map((l) => (
            <span key={l.from} className="risk-tick" style={{ left: `${l.from}%` }}><span>{l.name} {l.from}</span></span>
          ))}
        </div>
      </div>

      {factors.length > 0 ? (
        <div>
          <h3 className="section-title">What makes up the score</h3>
          <div className="factors">
            {factors.map((factor, i) => (
              <div className="factor" key={i}>
                <span className={`factor-pts ${factor.points > 0 ? 'pos' : factor.points < 0 ? 'neg' : 'zero'}`}>
                  {factor.points > 0 ? '+' : ''}{factor.points < 0 ? `−${-factor.points}` : factor.points}
                </span>
                <span className="factor-bar" aria-hidden="true">
                  <span className={factor.points < 0 ? 'neg' : ''} style={{ width: `${Math.min(100, Math.abs(factor.points))}%` }} />
                </span>
                <span className={`cap${factor.points ? '' : ' dim'}`}>{factor.reason}</span>
              </div>
            ))}
          </div>
        </div>
      ) : explanation && <div className="pre-line">{explanation}</div>}

      {notes.length > 0 && <div className="small dim">{notes.join(' ')}</div>}
      <div className="small dim">This is the risk of the whole incident. It is not the same as an alert’s severity, which is only one of its factors.</div>
    </div>
  )
}
