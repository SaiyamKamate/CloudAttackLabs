import { api } from '../../api.js'
import { useApi } from '../../lib/hooks.js'
import { KeyValue, Panel } from '../ui/Layout.jsx'
import { StatusBadge } from '../ui/Badges.jsx'
import { ErrorState, LoadingState } from '../ui/States.jsx'

// The active response policy (read-only: a versioned YAML file): approval rules,
// limits, the action catalog and the recommendation rules.
export default function ResponsePolicyPanel() {
  const policy = useApi(() => api.getResponsePolicy(), [])

  if (policy.loading) return <Panel title="Response policy"><LoadingState compact /></Panel>
  if (policy.error && !policy.data) {
    return <Panel title="Response policy"><ErrorState compact message={policy.error} onRetry={policy.reload} /></Panel>
  }
  const p = policy.data

  return (
    <Panel title="Response policy">
      <div className="stack">
        <KeyValue rows={[
          ['Version', <code key="v">{p.version}</code>],
          ['Source', p.source],
          ['Admin override', p.approval.admin_override
            ? 'An admin may approve their own request where separation of duties applies; it is recorded as an override.'
            : 'Off'],
          ['Execution limit', `${p.limits.max_executions_per_incident_per_hour} executed action(s) per incident per hour`],
        ]} />
        <div className="table-wrap boxed"><table className="table compact">
          <thead><tr><th>Action</th><th>Disruptive</th><th>Reversible</th><th>Approval</th><th>Verification</th></tr></thead>
          <tbody>
            {p.actions.map((a) => (
              <tr key={a.action}>
                <td><code>{a.action}</code><div className="cell-sub">{a.title}</div></td>
                <td>{a.disruptive ? 'yes' : 'no'}</td>
                <td>{a.reversible ? 'yes' : <StatusBadge tone="warn">no</StatusBadge>}</td>
                <td className="flow">
                  {a.effective_approval.approvals_required} approver(s)
                  {a.effective_approval.separation_of_duties ? ', not the requester' : ''}; expires after {a.effective_approval.expires_after_minutes} min
                </td>
                <td><code>{a.verification}</code></td>
              </tr>
            ))}
          </tbody>
        </table></div>
        <div className="table-wrap boxed"><table className="table compact">
          <thead><tr><th>Recommendation rule</th><th>When</th><th>Proposes</th></tr></thead>
          <tbody>
            <tr><td><code>scenario_response</code></td><td className="flow">always, priority 100</td><td className="flow">the incident scenario’s own response</td></tr>
            {p.recommendations.map((r) => (
              <tr key={r.id}>
                <td><code>{r.id}</code></td>
                <td className="flow">alerts from {r.rule_ids.join(', ')}; risk level at least {r.min_risk_level}; priority {r.priority}</td>
                <td className="flow"><code>{r.action}</code></td>
              </tr>
            ))}
          </tbody>
        </table></div>
        <div className="small dim">
          Approval can never be switched off. The policy is a versioned file reviewed like code; to change it, edit it,
          raise its version and rebuild the backend. See docs/response-engine.md.
        </div>
      </div>
    </Panel>
  )
}
