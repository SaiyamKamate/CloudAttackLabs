import { ShieldCheck } from 'lucide-react'
import { api } from '../../api.js'
import { useApi } from '../../lib/hooks.js'
import { KeyValue, Panel } from '../ui/Layout.jsx'
import { StatusBadge } from '../ui/Badges.jsx'
import { ErrorState, LoadingState } from '../ui/States.jsx'

// The active response policy (read-only: a versioned YAML file): approval rules,
// limits, the action catalog and the recommendation rules.
export default function ResponsePolicyPanel() {
  const policy = useApi(() => api.getResponsePolicy(), [])

  if (policy.loading) return <Panel title="Response policy" icon={ShieldCheck}><LoadingState compact /></Panel>
  if (policy.error && !policy.data) {
    return <Panel title="Response policy" icon={ShieldCheck}><ErrorState compact message={policy.error} onRetry={policy.reload} /></Panel>
  }
  const p = policy.data

  return (
    <Panel title="Response policy" icon={ShieldCheck}>
      <div className="stack">
        <KeyValue rows={[
          ['Version', <code key="v">{p.version}</code>],
          ['Source', p.source],
          ['Admin override', p.approval.admin_override
            ? 'An admin may approve their own request where separation of duties applies; it is recorded as an override.'
            : 'Off'],
          ['Execution limit', `${p.limits.max_executions_per_incident_per_hour} executed action(s) per incident per hour`],
        ]} />
        <table className="risk-history">
          <thead><tr><th>Action</th><th>Disruptive</th><th>Reversible</th><th>Approval</th><th>Verification</th></tr></thead>
          <tbody>
            {p.actions.map((a) => (
              <tr key={a.action}>
                <td><code>{a.action}</code><div className="small dim">{a.title}</div></td>
                <td>{a.disruptive ? 'yes' : 'no'}</td>
                <td><StatusBadge tone={a.reversible ? 'ok' : 'warn'}>{a.reversible ? 'yes' : 'no'}</StatusBadge></td>
                <td className="small">
                  {a.effective_approval.approvals_required} approver(s)
                  {a.effective_approval.separation_of_duties ? ', not the requester' : ''}; expires after {a.effective_approval.expires_after_minutes} min
                </td>
                <td><code className="small">{a.verification}</code></td>
              </tr>
            ))}
          </tbody>
        </table>
        <table className="risk-history">
          <thead><tr><th>Recommendation rule</th><th>When</th><th>Proposes</th></tr></thead>
          <tbody>
            <tr><td><code>scenario_response</code></td><td className="small">always, priority 100</td><td className="small">the incident scenario’s own response</td></tr>
            {p.recommendations.map((r) => (
              <tr key={r.id}>
                <td><code>{r.id}</code></td>
                <td className="small">alerts from {r.rule_ids.join(', ')}; risk level at least {r.min_risk_level}; priority {r.priority}</td>
                <td className="small"><code>{r.action}</code></td>
              </tr>
            ))}
          </tbody>
        </table>
        <div className="small dim">
          Approval can never be switched off. The policy is a versioned file reviewed like code; to change it, edit it,
          raise its version and rebuild the backend. See docs/response-engine.md.
        </div>
      </div>
    </Panel>
  )
}
