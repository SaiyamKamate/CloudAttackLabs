import { api } from '../../api.js'
import { useAuth } from '../../lib/context.js'
import { useApi } from '../../lib/hooks.js'
import { useAction } from '../../lib/useAction.js'
import { riskLevelTone } from '../../lib/describe.js'
import { RiskLevel } from '../ui/Badges.jsx'
import { KeyValue, Panel } from '../ui/Layout.jsx'
import { ErrorState, LoadingState } from '../ui/States.jsx'

// The active risk model (read-only: it is a versioned YAML file), how many open
// incidents sit at each level, and, for admins, reassessing them all.
export default function RiskModelPanel() {
  const model = useApi(() => api.getRiskModel(), [])
  const summary = useApi(() => api.getRiskSummary(), [])
  const { can } = useAuth()
  const [busy, run] = useAction()

  async function reassessAll() {
    const outcome = await run('Reassess open incidents', () => api.reassessOpenIncidents(), {
      success: (r) => `${r.reassessed.length} open incident(s) reassessed with model ${r.model_version}`,
    })
    if (outcome.ok) summary.reload()
  }

  if (model.loading) return <Panel title="Risk model"><LoadingState compact /></Panel>
  if (model.error && !model.data) {
    return <Panel title="Risk model"><ErrorState compact message={model.error} onRetry={model.reload} /></Panel>
  }
  const m = model.data
  const f = m.factors
  const s = summary.data

  return (
    <Panel title="Risk model" actions={can('admin') && (
      <button className="btn btn-sm" onClick={reassessAll} disabled={Boolean(busy)}
        title="Assess every open incident again with this model version">
        Reassess open incidents
      </button>
    )}>
      <div className="stack">
        <KeyValue rows={[
          ['Version', <code key="v">{m.version}</code>],
          ['Source', m.source],
          ['Levels', <span key="l" className="row gap-lg">
            {m.levels.map((level) => (
              <RiskLevel key={level.name} level={level.name} tone={riskLevelTone(level.name, level.min_score)} suffix={` from ${level.min_score}`} />
            ))}
          </span>],
          ['Open incidents', s
            ? <span key="o">{s.open_incidents}: {Object.entries(s.by_level).map(([level, n]) => `${n} ${level}`).join(', ')}
                {s.unscored ? `, ${s.unscored} not scored` : ''}</span>
            : '—'],
          ['Assessed with an older model', s ? (s.assessed_with_older_model
            ? `${s.assessed_with_older_model} open incident(s); reassess them to use version ${m.version}`
            : 'none') : '—'],
        ]} />
        <div className="table-wrap boxed"><table className="table compact">
          <thead><tr><th>Factor</th><th>Points</th></tr></thead>
          <tbody>
            <tr><td>Severity (highest alert)</td><td className="flow">{Object.entries(f.severity.points).map(([k, v]) => `${k} ${v}`).join(', ')}</td></tr>
            <tr><td>Events over the threshold</td><td className="flow">{f.volume.points_per_event} each, at most {f.volume.max_points}</td></tr>
            <tr><td>Correlated alerts beyond the first</td><td className="flow">{f.correlated_alerts.points_per_alert} each, at most {f.correlated_alerts.max_points}</td></tr>
            <tr><td>Asset criticality</td><td className="flow">{Object.entries(f.asset_criticality.points).map(([k, v]) => `${k} ${v >= 0 ? '+' : ''}${v}`).join(', ')}; bundled lab counts as {f.asset_criticality.bundled_lab}</td></tr>
            <tr><td>Ongoing activity</td><td className="flow">+{f.ongoing_activity.points} if evidence arrived after the incident opened, within {f.ongoing_activity.window_minutes} min</td></tr>
            <tr><td>Verified response still applied</td><td className="flow">−{f.verified_response.points}</td></tr>
          </tbody>
        </table></div>
        <div className="small dim">
          The model is a versioned file reviewed like code. To change it, edit it, raise its version, rebuild the backend (docker compose up -d --build backend),
          then reassess open incidents. Earlier assessments keep the version they used. See docs/risk-model.md.
        </div>
      </div>
    </Panel>
  )
}
