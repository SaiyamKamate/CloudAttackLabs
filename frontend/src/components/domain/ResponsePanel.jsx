import { useEffect, useState } from 'react'
import { ChevronRight, RefreshCw } from 'lucide-react'
import { api } from '../../api.js'
import { useAuth, usePlatform, useUI } from '../../lib/context.js'
import {
  auditDetail, describeParameters, inPlainWords, planStatusTone, responseStatusTone, responseVerification,
} from '../../lib/describe.js'
import { fmt, humanize } from '../../lib/format.js'
import { StatusBadge } from '../ui/Badges.jsx'
import { Callout, KeyValue, Panel, SectionTitle } from '../ui/Layout.jsx'
import Steps from '../ui/Steps.jsx'
import { LoadingState } from '../ui/States.jsx'

const OPEN_PLAN = ['draft', 'pending_approval', 'in_progress']
const APPLIED = ['verified', 'inconclusive', 'rollback_failed']
const ACTION_TITLES = {
  temporary_rate_limit: 'Temporary login rate limit',
  suspend_test_account: 'Suspend the probing test account',
  stop_container: 'Stop the test container',
  quarantine_iam_role: 'Quarantine the AWS IAM lab role',
}

// The incident's response: recommendations, the response plan (each action with
// its preview, approvals, attempts, verification and rollback) and earlier
// responses. Every status and outcome is shown as the backend returns it; this
// component never decides that something worked. `onChange`, if given, is called
// after each step so the page around it can refresh.
export default function ResponsePanel({ incidentId, onChange, closed = false }) {
  const { confirm, notify } = useUI()
  const { refreshAttention } = usePlatform()
  const { user, can } = useAuth()
  const mayRequest = can('operator')
  const mayDecide = can('approver')
  const [responses, setResponses] = useState([])
  const [plans, setPlans] = useState([])
  const [recs, setRecs] = useState([])
  const [chosen, setChosen] = useState([])
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(null)
  const [loaded, setLoaded] = useState(false)

  async function load() {
    try {
      const [incident, planList, recList] = await Promise.all([
        api.getIncident(incidentId), api.listIncidentPlans(incidentId), api.getRecommendations(incidentId),
      ])
      setResponses(incident.responses)
      setPlans(planList)
      setRecs(recList)
      setError(null)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoaded(true)
    }
  }

  useEffect(() => {
    // Fetch when the selected incident changes. State is set after the await.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [incidentId])

  async function act(label, call, describe) {
    setBusy(label)
    setError(null)
    try {
      const result = await call()
      const bad = ['failed', 'inconclusive', 'rollback_failed', 'partially_completed'].includes(result?.status)
      notify(bad ? 'error' : 'success', describe(result), result?.action ? inPlainWords(result) : undefined)
    } catch (err) {
      setError(err.message)
      notify('error', `${label} failed`, err.message)
    } finally {
      await load()
      setBusy(null)
      refreshAttention()
      if (onChange) onChange()
    }
  }

  // --- steps --------------------------------------------------------------------------
  async function requestScenarioResponse() {
    const ok = await confirm({
      title: 'Request the scenario’s response?',
      message: 'The action and its parameters come from the scenario. It is previewed and waits for approval; nothing is changed until it is approved.',
      confirmLabel: 'Request response',
    })
    if (ok) act('Request', () => api.requestResponse(incidentId), (r) => `Response requested: ${r.action}`)
  }

  async function recommend() {
    await act('Recommend', () => api.generateRecommendations(incidentId), (list) => `${list.length} recommendation(s)`)
    setChosen([])
  }

  async function createPlan() {
    const ok = await confirm({
      title: `Create a plan with ${chosen.length} action(s)?`,
      message: 'Each action is previewed and then waits for approval. They run in the order shown; if one does not succeed, the ones after it are skipped. Nothing is changed until an approver approves.',
      confirmLabel: 'Create and submit plan',
    })
    if (!ok) return
    const ordered = recs.filter((r) => chosen.includes(r.id)).map((r) => r.id)
    act('Create plan', async () => {
      const plan = await api.createPlan(incidentId, ordered)
      return api.submitPlan(plan.id)
    }, (plan) => `Plan ${plan.status.replace('_', ' ')}`)
    setChosen([])
  }

  async function approve(response) {
    const impact = response.impact ?? {}
    const override = impact.approval?.separation_of_duties && response.requested_by === user.username
    const reason = await confirm({
      title: 'Approve and execute this response?',
      message: (
        <div className="stack-sm">
          <div>The backend will {impact.change ?? describeParameters(response)} now, then verify it. This changes the lab.</div>
          {impact.operational_impact && <div className="small muted">Impact: {impact.operational_impact}</div>}
          <div className="small muted">{impact.reversible ? `Reversible: ${impact.rollback}` : 'Not reversible.'}</div>
          {override && (
            <Callout tone="warn">You requested this response. Approving it yourself is recorded as an admin override of separation of duties; give the reason.</Callout>
          )}
        </div>
      ),
      confirmLabel: 'Approve and execute',
      danger: true,
      input: { label: 'Reason', required: Boolean(override), placeholder: override ? 'Why you approve your own request' : '' },
    })
    if (reason !== null) act('Approve', () => api.approveResponse(response.id, reason || undefined), (r) => `Response ${r.status}`)
  }

  async function reject(response) {
    const reason = await confirm({
      title: 'Reject this response?',
      message: 'Nothing is changed in the lab. A new response can be requested afterwards.',
      confirmLabel: 'Reject',
      input: { label: 'Reason', required: true, placeholder: 'Why it should not run' },
    })
    if (reason) act('Reject', () => api.rejectResponse(response.id, reason), () => 'Response rejected')
  }

  async function reverify(response) {
    act('Verify again', () => api.reverifyResponse(response.id), (r) => `Verification: ${r.status}`)
  }

  async function rollback(response) {
    const reason = await confirm({
      title: 'Roll back this response?',
      message: response.impact?.rollback ?? 'Restore the state captured before it ran, then verify it.',
      confirmLabel: 'Roll back',
      danger: true,
      input: { label: 'Reason', required: true, placeholder: 'Why it should be undone' },
    })
    if (reason) act('Roll back', () => api.rollbackResponse(response.id, reason), (r) => `Rollback: ${r.status.replace('_', ' ')}`)
  }

  async function approvePlan(plan) {
    const reason = await confirm({
      title: 'Approve and run every waiting action of this plan?',
      message: 'They run in order and each one is verified. If one does not succeed, the ones after it are skipped.',
      confirmLabel: 'Approve all',
      danger: true,
      input: { label: 'Reason', required: false },
    })
    if (reason !== null) act('Approve plan', () => api.approvePlan(plan.id, reason || undefined), (p) => `Plan ${p.status.replace('_', ' ')}`)
  }

  async function rejectPlan(plan) {
    const reason = await confirm({
      title: 'Reject this plan?',
      message: 'Every waiting action is rejected. Nothing is changed in the lab.',
      confirmLabel: 'Reject plan',
      input: { label: 'Reason', required: true },
    })
    if (reason) act('Reject plan', () => api.rejectPlan(plan.id, reason), () => 'Plan rejected')
  }

  async function cancelPlan(plan) {
    const reason = await confirm({
      title: 'Cancel this plan?',
      message: 'Actions that have not run are cancelled. Anything already executed stays; use Roll back for that.',
      confirmLabel: 'Cancel plan',
      input: { label: 'Reason', required: false },
    })
    if (reason !== null) act('Cancel plan', () => api.cancelPlan(plan.id, reason || undefined), (p) => `Plan ${p.status}`)
  }

  // --- view -----------------------------------------------------------------------------
  const openPlan = plans.find((p) => OPEN_PLAN.includes(p.status))
  // Recommendations are a snapshot: once a response was requested after them, ask for new ones.
  const latestResponse = responses.reduce((t, r) => Math.max(t, new Date(r.requested_at).getTime()), 0)
  const recsCurrent = recs.length > 0 && new Date(recs[0].created_at).getTime() >= latestResponse
  const openIds = new Set(openPlan ? openPlan.actions.map((a) => a.id) : [])
  const history = [...responses].filter((r) => !openIds.has(r.id)).reverse()
  const busyOpen = responses.some((r) => ['pending_approval', 'approved', 'executed', 'verified', 'inconclusive'].includes(r.status))
  const canRequest = !closed && !openPlan && !busyOpen
  const handlers = { approve, reject, reverify, rollback }
  const perms = { mayDecide, mayRequest, busy }

  return (
    <Panel title="Response" actions={
      <>
        {!closed && (
          <button className="btn btn-sm" disabled={Boolean(busy) || !mayRequest} onClick={recommend}
            title={mayRequest ? 'Work out which actions fit this incident (nothing is executed)' : 'Needs the operator role'}>
            Recommend actions
          </button>
        )}
        {canRequest && (
          <button className="btn btn-sm" disabled={Boolean(busy) || !mayRequest} onClick={requestScenarioResponse}
            title={mayRequest ? 'The scenario’s own response as a one-action plan' : 'Needs the operator role'}>
            Request scenario response
          </button>
        )}
        <button className="btn btn-sm btn-icon" disabled={Boolean(busy)} onClick={load} aria-label="Refresh response" title="Refresh"><RefreshCw size={13} /></button>
      </>
    }>
      <div className="stack">
        {error && <Callout tone="crit">{error}</Callout>}
        {!loaded && <LoadingState compact />}
        {busy && (
          <div className="stack-sm">
            <div className="progress" />
            <div className="small muted">{busy.startsWith('Approve') ? 'Executing and verifying on the lab; waiting for the backend…' : 'Working…'}</div>
          </div>
        )}

        {recs.length > 0 && !recsCurrent && !openPlan && !closed && (
          <div className="small muted">The last recommendations predate the latest response; use “Recommend actions” for current ones.</div>
        )}
        {recsCurrent && !openPlan && !closed && (
          <section className="stack-sm">
            <SectionTitle right={<span className="small dim">Policy {recs[0].policy_version}</span>}>Recommended actions</SectionTitle>
            {recs.map((rec) => (
              <label key={rec.id} className={`rec${rec.blocked_reason ? ' blocked' : chosen.includes(rec.id) ? ' chosen' : ''}`}>
                <input type="checkbox" disabled={Boolean(rec.blocked_reason) || !mayRequest}
                  checked={chosen.includes(rec.id)}
                  onChange={(e) => setChosen(e.target.checked ? [...chosen, rec.id] : chosen.filter((id) => id !== rec.id))} />
                <div className="stack-xs fill">
                  <div className="row gap-lg">
                    <b>{ACTION_TITLES[rec.action] ?? rec.action}</b>
                    <StatusBadge tone={rec.reversible ? 'ok' : 'warn'}>{rec.reversible ? 'reversible' : 'not reversible'}</StatusBadge>
                    <span className="small dim">Needs approval</span>
                  </div>
                  <div>{rec.reason}</div>
                  <div className="small muted">Benefit: {rec.benefit}</div>
                  <div className="small muted">Side effects: {rec.side_effects}</div>
                  <div className="small dim">
                    Evidence: {rec.evidence.alert_ids?.length ?? 0} alert(s), {rec.evidence.event_count} event(s)
                    {rec.evidence.source_ips?.length ? `, from ${rec.evidence.source_ips.join(', ')}` : ''}
                    {rec.evidence.containers?.length ? `, container ${rec.evidence.containers.join(', ')}` : ''}. Confidence: {rec.evidence.confidence}.
                  </div>
                  {rec.blocked_reason && <div className="small tone-warn">Cannot run now: {rec.blocked_reason}</div>}
                </div>
              </label>
            ))}
            <div className="row">
              <button className="btn btn-sm btn-primary" disabled={Boolean(busy) || !chosen.length || !mayRequest} onClick={createPlan}>
                Create plan{chosen.length ? ` (${chosen.length})` : ''}
              </button>
              <span className="small muted">Recommendations never execute anything by themselves.</span>
            </div>
          </section>
        )}

        {openPlan && (
          <section className="stack-sm">
            <div className="row-between">
              <div className="stack-xs" style={{ gap: 0 }}>
                <div className="row">
                  <h3 className="section-title">Response plan</h3>
                  <StatusBadge tone={planStatusTone(openPlan.status)}>{openPlan.status}</StatusBadge>
                </div>
                <span className="small dim">Created by {openPlan.created_by} when the incident’s risk was {openPlan.risk_score_at_creation ?? 'not scored'}{openPlan.risk_level_at_creation ? ` (${openPlan.risk_level_at_creation})` : ''}</span>
              </div>
              <div className="row">
                {openPlan.actions.some((a) => a.status === 'pending_approval') && openPlan.actions.length > 1 && (
                  <>
                    <button className="btn btn-sm btn-primary" disabled={Boolean(busy) || !mayDecide} onClick={() => approvePlan(openPlan)}
                      title={mayDecide ? undefined : 'Needs the approver role'}>Approve all</button>
                    <button className="btn btn-sm btn-danger" disabled={Boolean(busy) || !mayDecide} onClick={() => rejectPlan(openPlan)}
                      title={mayDecide ? undefined : 'Needs the approver role'}>Reject plan</button>
                  </>
                )}
                {openPlan.actions.some((a) => ['proposed', 'pending_approval'].includes(a.status)) && (
                  <button className="btn btn-sm" disabled={Boolean(busy) || !(mayDecide || openPlan.created_by === user.username)}
                    onClick={() => cancelPlan(openPlan)}>Cancel plan</button>
                )}
              </div>
            </div>
            {openPlan.actions.map((r) => <ActionCard key={r.id} response={r} {...handlers} {...perms} />)}
          </section>
        )}

        {loaded && !openPlan && responses.length === 0 && !error && (
          <div className="muted">No response has been requested for this incident.{closed ? '' : ' Use “Recommend actions” to see which ones fit it.'}</div>
        )}

        {history.length > 0 && (
          <section className="stack-sm">
            <SectionTitle>{openPlan ? 'Earlier responses' : 'Responses'}</SectionTitle>
            {history.map((r, i) => <ActionCard key={r.id} response={r} collapsed={i > 0} {...handlers} {...perms} />)}
          </section>
        )}
      </div>
    </Panel>
  )
}

// Where one response stands, stage by stage, from the times and results the
// backend recorded on it.
function lifecycle(r, verification) {
  // The date is under Requested; later stages repeat it only when it differs.
  const day = new Date(r.requested_at).toDateString()
  const at = (t) => (new Date(t).toDateString() === day ? new Date(t).toLocaleTimeString() : fmt(t))
  const by = (who, t) => [who && `by ${who}`, t && at(t)].filter(Boolean).join(', ')
  const notRun = ['rejected', 'cancelled', 'expired', 'skipped'].includes(r.status)
  const decision = {
    proposed: { state: 'none', value: 'not submitted yet' },
    pending_approval: { state: 'warn', value: 'awaiting approval', sub: r.expires_at ? `expires ${at(r.expires_at)}` : undefined },
    rejected: { state: 'fail', value: 'rejected', sub: by(r.decided_by, r.decided_at) },
    cancelled: { state: 'none', value: 'cancelled' },
    expired: { state: 'none', value: 'expired' },
    skipped: { state: 'none', value: 'skipped' },
  }[r.status] ?? { state: 'done', value: 'approved', sub: by(r.decided_by, r.decided_at) }

  let executed = { state: 'none', value: notRun ? 'not run' : 'waiting' }
  if (r.executed_at) executed = { state: 'done', value: 'executed', sub: at(r.executed_at) }
  else if (r.status === 'approved') executed = { state: 'active', value: 'executing' }
  else if (r.status === 'failed') executed = { state: 'fail', value: 'failed' }

  let verified = { state: 'none', value: notRun || !r.executed_at ? '—' : 'not verified yet' }
  if (r.status === 'executed') verified = { state: 'active', value: 'not verified yet' }
  else if (verification.tone === 'ok') verified = { state: 'done', value: 'passed', sub: r.verified_at ? at(r.verified_at) : undefined }
  else if (verification.tone === 'warn') verified = { state: 'warn', value: 'inconclusive' }
  else if (verification.tone === 'crit' && r.executed_at) verified = { state: 'fail', value: 'failed' }

  const undo = {
    reverted: { state: 'done', value: 'reverted', sub: 'by cleanup or a reset' },
    rolled_back: { state: 'done', value: 'rolled back' },
    rollback_failed: { state: 'fail', value: 'not confirmed' },
  }[r.status] ?? { state: 'none', value: APPLIED.includes(r.status) ? 'still in effect' : '—' }

  return [
    { name: 'Requested', state: 'done', value: 'requested', sub: [r.requested_by && `by ${r.requested_by}`, fmt(r.requested_at)].filter(Boolean).join(', ') },
    { name: 'Decision', ...decision },
    { name: 'Execution', ...executed },
    { name: 'Verification', ...verified },
    { name: 'Undone', ...undo },
  ]
}

// One response action: status, what it does, its preview, decisions and attempts.
function ActionCard({ response, collapsed = false, approve, reject, reverify, rollback, mayDecide, mayRequest, busy }) {
  const [audit, setAudit] = useState(null)
  const verification = responseVerification(response)
  const impact = response.impact ?? {}

  async function loadAudit() {
    setAudit(await api.listAudit({ object_type: 'response_action', object_id: response.id }))
  }

  return (
    <details className="action-card" open={!collapsed}>
      <summary>
        <ChevronRight size={14} aria-hidden="true" />
        <span className="strong">{response.sequence && response.plan_id ? `${response.sequence}. ` : ''}{ACTION_TITLES[response.action] ?? humanize(response.action)}</span>
        <StatusBadge tone={responseStatusTone(response.status)}>{response.status}</StatusBadge>
        <span className="small dim">{fmt(response.requested_at)}</span>
      </summary>
      <div className="action-card-body">
        <div>{inPlainWords(response)}</div>
        <Steps steps={lifecycle(response, verification)} small />
        {response.action === 'temporary_rate_limit' && response.verification_result?.received?.statuses && (
          <div className="small">
            Follow-up logins sent: {response.verification_result.sent.attempts}. ShopCloud answered:{' '}
            <code>{response.verification_result.received.statuses.map((s) => s ?? 'no answer').join(', ')}</code>
          </div>
        )}

        {response.status === 'pending_approval' && (
          <div className="decision row-between">
            <span className="fill">
              <b>Decision needed.</b> Approving will {impact.change ?? describeParameters(response)}, then verify it.
              {!mayDecide && ' Only an approver can decide.'}
            </span>
            <div className="row">
              <button className="btn btn-sm btn-primary" disabled={Boolean(busy) || !mayDecide} title={mayDecide ? undefined : 'Needs the approver role'} onClick={() => approve(response)}>Approve…</button>
              <button className="btn btn-sm btn-danger" disabled={Boolean(busy) || !mayDecide} title={mayDecide ? undefined : 'Needs the approver role'} onClick={() => reject(response)}>Reject…</button>
            </div>
          </div>
        )}
        {APPLIED.includes(response.status) && (
          <div className="row">
            {response.status !== 'rollback_failed' && (
              <button className="btn btn-sm" disabled={Boolean(busy) || !mayRequest} title={mayRequest ? 'Run the verification again' : 'Needs the operator role'} onClick={() => reverify(response)}>Verify again</button>
            )}
            {impact.reversible !== false && (
              <button className="btn btn-sm btn-danger" disabled={Boolean(busy) || !mayDecide} title={mayDecide ? 'Restore the state from before it ran, then verify it' : 'Needs the approver role'} onClick={() => rollback(response)}>Roll back…</button>
            )}
          </div>
        )}

        {impact.change && (
          <details className="details">
            <summary>Impact preview (shown before approval)</summary>
            <KeyValue rows={[
              ['Resource', impact.resource],
              ['Before', impact.current_state],
              ['Change', impact.change],
              ['Benefit', impact.security_benefit],
              ['Operational impact', impact.operational_impact],
              ['Reversible', impact.reversible ? `Yes. ${impact.rollback}` : `No. ${impact.rollback}`],
              ['Permissions', impact.required_permissions],
              ['Prerequisites', impact.prerequisites],
              ['Verification', impact.verification],
              ['Approval', impact.approval ? `${impact.approval.approvals_required} approver(s)${impact.approval.separation_of_duties ? ', not the requester' : ''}; expires after ${impact.approval.expires_after_minutes} min` : '—'],
              ['Expires', response.expires_at ? fmt(response.expires_at) : '—'],
            ]} />
          </details>
        )}

        {(response.approvals?.length > 0 || response.attempts?.length > 0) && (
          <div className="table-wrap boxed">
            <table className="table compact">
              <thead><tr><th>When</th><th>Step</th><th>By</th><th>Outcome</th></tr></thead>
              <tbody>
                {[
                  ...(response.approvals ?? []).map((a) => ({ at: a.decided_at, step: a.decision, by: `${a.decided_by} (${a.role})`, outcome: a.reason ?? '' })),
                  ...(response.attempts ?? []).map((a) => ({ at: a.started_at, step: a.kind.replace('_', ' '), by: a.actor, outcome: `${a.outcome ?? 'running'}${a.error ? `: ${a.error}` : ''}` })),
                ].sort((x, y) => new Date(x.at) - new Date(y.at)).map((row, i) => (
                  <tr key={i}><td className="nowrap">{fmt(row.at)}</td><td>{row.step}</td><td>{row.by}</td><td className="wrap">{row.outcome}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {audit === null ? (
          <button className="btn btn-sm" style={{ alignSelf: 'flex-start' }} onClick={loadAudit}>Show audit trail</button>
        ) : (
          <div className="table-wrap boxed">
            <table className="table compact">
              <thead><tr><th>Time</th><th>Action</th><th>Actor</th><th>Detail</th></tr></thead>
              <tbody>
                {[...audit].reverse().map((row) => (
                  <tr key={row.id}>
                    <td className="nowrap">{fmt(row.timestamp)}</td>
                    <td><code>{row.action}</code></td>
                    <td>{row.actor}</td>
                    <td className="wrap">{auditDetail(row)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </details>
  )
}
