// Plain-language descriptions of backend results. Moved unchanged in meaning
// from the original ResponsePanel and ScenariosPage so every page words them
// the same way.

// The check the engine repeated after the run. Works for any check; the
// "still denied" wording is used when the result carries that field.
export function verificationText(v) {
  if (!v) return null
  const request = v.sent ? `${v.sent.request} as ${v.sent.username}` : v.check
  const status = v.received?.status
  if (v.still_denied === true) {
    return `Verification passed: access is still denied (${request} returned ${status}).`
  }
  if (v.still_denied === false && status) {
    return `Verification FAILED: access is no longer denied (${request} returned ${status}).`
  }
  if (v.still_refused !== undefined && v.received && !v.error) {
    const answers = Object.entries(v.received.statuses ?? {}).map(([method, code]) => `${method} ${code}`).join(', ')
    const products = v.products_unchanged === true ? 'the products did not change' : 'the products CHANGED'
    return `Verification ${v.passed ? 'passed' : 'FAILED'}: ${v.sent.endpoint} answered ${answers} (405 expected), and ${products}.`
  }
  if (v.passed) return `Verification passed: ${v.check}.`
  return `Verification FAILED: ${v.check} could not be confirmed${v.error ? ` (${v.error})` : ''}.`
}

// Response actions. Each one the backend knows is named here; any other action gets
// neutral wording, never that of a known one, so a new action cannot be misdescribed.

// quarantine_iam_role takes no parameters: the role and the policies are fixed in the backend.
const LAB_ROLE = 'the AWS IAM lab role /cal-d4/cal-d4-lab'
const isQuarantine = (action) => action === 'quarantine_iam_role'

// What approving does, as the end of "Approving will ...". Used when the backend sent no preview.
export function describeParameters(response) {
  const parameters = response.parameters ?? {}
  switch (response.action) {
    case 'stop_container':
      return `stop the test container ${parameters.container_id} (${parameters.target})`
    case 'suspend_test_account':
      return `suspend the test account ${parameters.username} and revoke its sessions`
    case 'temporary_rate_limit':
      return `at most ${parameters.max_attempts} login attempts per ${parameters.window_seconds} seconds`
    case 'quarantine_iam_role':
      return `attach the AWS-managed policy AWSDenyAll, which denies every action, to ${LAB_ROLE}`
    default:
      return `run the action ${response.action ?? 'unknown'}`
  }
}

export function responseTarget(response) {
  const parameters = response.parameters ?? {}
  switch (response.action) {
    case 'stop_container':
      return parameters.target ? `${parameters.target} (${parameters.container_id ?? '—'})` : 'test container'
    case 'suspend_test_account':
      return `ShopCloud account ${parameters.username ?? '—'}`
    case 'temporary_rate_limit':
      return 'ShopCloud login'
    case 'quarantine_iam_role':
      return 'AWS IAM lab role /cal-d4/cal-d4-lab'
    default:
      return response.impact?.resource ?? 'Target not described'
  }
}

// What a verification found, as a clause. Only fields the result carries are used.
export function blockedSentence(result) {
  const { check, received, sent } = result ?? {}
  if (check === 'lab_role_quarantined') return quarantineFinding(result)
  if (received && sent) {
    if (check === 'container_not_running') {
      return `the test container ${sent.container} is ${received.running ? 'STILL running' : 'no longer running'}`
    }
    if (check === 'login_refused_account_disabled') {
      const account = received.account ?? {}
      return `ShopCloud reports ${sent.username} as ${account.disabled ? 'suspended' : 'NOT suspended'} with ` +
        `${account.active_sessions ?? '?'} active session(s), and a deliberately wrong login was answered ` +
        `${received.login_status ?? 'with no answer'} (403 expected)`
    }
    if (received.blocked_429 !== undefined) {
      return `${received.blocked_429} of ${sent.attempts} follow-up logins were blocked with 429`
    }
  }
  return checkFinding(result)
}

// Any other check: its name and outcome, nothing about what it looked at.
function checkFinding(result) {
  const name = result?.check ? `the check ${result.check}` : 'the check'
  if (result?.passed === true) return `${name} passed`
  if (result?.passed === false) return `${name} did not pass${result.error ? ` (${clause(result.error)})` : ''}`
  return `${name} has no recorded details`
}

// A backend error that ends in a full stop, for use inside a sentence.
function clause(text) {
  return String(text).replace(/\.$/, '')
}

// lab_role_quarantined: whether AWSDenyAll was read on the role, and what the role could
// still do (the probes are calls made as the lab role; each must be denied).
function quarantineFinding(result) {
  const attached = result.observed?.awsdenyall_attached
  if (attached === false) return `AWSDenyAll is NOT attached to ${LAB_ROLE}`
  const probes = Object.entries(result.probes?.observed ?? {})
  if (attached !== true || probes.length === 0) return checkFinding(result)
  const open = probes.filter(([, answer]) => answer !== 'deny')
  const found = open.length === 0
    ? `and all ${probes.length} test calls made as that role were denied`
    : `but ${open.length} of ${probes.length} test calls made as that role were NOT denied (${open.map(([name, answer]) => `${name}: ${answer}`).join(', ')})`
  return `AWSDenyAll is attached to ${LAB_ROLE}, ${found}`
}

// Statuses added by the response engine (Phase 3), the same for every action.
function engineWords(response) {
  const rollback = response.rollback_result
  switch (response.status) {
    case 'proposed':
      return 'Proposed in a draft plan. Nothing is previewed, decided or changed yet.'
    case 'inconclusive':
      return 'Executed, but verification could not tell whether it worked. It does not lower the risk score; verify it again.'
    case 'rolled_back':
      return `Rolled back: the state from before the action was restored and verified${rollback?.reason ? ` (reason: ${rollback.reason})` : ''}.`
    case 'rollback_failed':
      return `A rollback was attempted but the restored state was not confirmed${rollback?.error ? `: ${rollback.error}` : ''}. The change may still be in effect.`
    case 'cancelled':
      return 'Cancelled before it ran. Nothing was changed.'
    case 'expired':
      return 'Expired: it was not approved in time. Nothing was changed.'
    case 'skipped':
      return 'Skipped: an earlier action of its plan did not succeed. Nothing was changed.'
    default:
      return null
  }
}

// The status and verification result as one plain sentence.
export function inPlainWords(response) {
  const result = response.verification_result
  // First: its rollback and an inconclusive check mean something else than for the others.
  const quarantine = isQuarantine(response.action) ? quarantineWords(response, result) : null
  if (quarantine) return quarantine
  const shared = engineWords(response)
  if (shared) return shared
  switch (response.action) {
    case 'temporary_rate_limit': return rateLimitWords(response, result)
    case 'stop_container': return stopContainerWords(response, result)
    case 'suspend_test_account': return suspendAccountWords(response, result)
    default: return otherActionWords(response, result)
  }
}

function rateLimitWords(response, result) {
  switch (response.status) {
    case 'pending_approval':
      return 'Waiting for approval. Nothing has been changed on ShopCloud.'
    case 'rejected':
      return `Rejected by ${response.decided_by}. ShopCloud was not changed.`
    case 'approved':
      return `Approved by ${response.decided_by}; it is being applied.`
    case 'executed':
      return 'The rate limit is applied on ShopCloud; it has not been verified yet.'
    case 'verified':
      return `Verified: ${blockedSentence(result)}.`
    case 'failed':
      if (result?.received) {
        return `Failed: ${blockedSentence(result)}; the ${result.received.expected_blocked} sent beyond the limit should all have been.`
      }
      return `Failed while trying to ${result?.stage === 'execute' ? 'apply the rate limit' : 'verify it'}: ${result?.error ?? 'unknown error'}`
    case 'reverted':
      return (
        'Reverted: the rate limit is off again.' + baselineWords(response) +
        (result?.received ? ` Before that it was verified: ${blockedSentence(result)}.` : '')
      )
    default:
      return ''
  }
}

function stopContainerWords(response, result) {
  switch (response.status) {
    case 'pending_approval':
      return 'Waiting for approval. Nothing has been changed on the test container.'
    case 'rejected':
      return `Rejected by ${response.decided_by}. The test container was not touched.`
    case 'approved':
      return `Approved by ${response.decided_by}; the test container is being stopped.`
    case 'executed':
      return 'The test container was stopped; it has not been verified yet.'
    case 'verified':
      return `Verified: ${blockedSentence(result)}.`
    case 'failed':
      if (result?.refused) return `Refused, nothing was stopped: ${result.error}`
      if (result?.received) return `Failed: ${blockedSentence(result)}.`
      return `Failed while trying to ${result?.stage === 'execute' ? 'stop the container' : 'verify it'}: ${result?.error ?? 'unknown error'}`
    case 'reverted':
      return (
        'Reverted: cleanup recreated the test container.' + baselineWords(response) +
        (result?.received ? ` Before that it was verified: ${blockedSentence(result)}.` : '')
      )
    default:
      return ''
  }
}

function suspendAccountWords(response, result) {
  const account = response.parameters?.username ?? 'the account'
  switch (response.status) {
    case 'pending_approval':
      return `Waiting for approval. ${account} has not been touched.`
    case 'rejected':
      return `Rejected by ${response.decided_by}. ${account} was not suspended.`
    case 'approved':
      return `Approved by ${response.decided_by}; ${account} is being suspended.`
    case 'executed':
      return `${account} was suspended on ShopCloud; it has not been verified yet.`
    case 'verified':
      return `Verified: ${blockedSentence(result)}.`
    case 'failed':
      if (result?.received) return `Failed: ${blockedSentence(result)}.`
      return `Failed while trying to ${result?.stage === 'execute' ? `suspend ${account}` : 'verify it'}: ${result?.error ?? 'unknown error'}`
    case 'reverted':
      return (
        `Reverted: the target's reset enabled ${account} again.` + baselineWords(response) +
        (result?.received ? ` Before that it was verified: ${blockedSentence(result)}.` : '')
      )
    default:
      return ''
  }
}

// AWSDenyAll on the AWS IAM lab role. Rollback and cleanup do not restore the state from before
// (it held the unauthorized cal-d4-marker policy): they end at the role's baseline. Returns null
// for the statuses the engine words the same for every action.
function quarantineWords(response, result) {
  const error = clause(result?.error ?? result?.reason ?? 'unknown error')
  switch (response.status) {
    case 'pending_approval':
      return 'Waiting for approval. Nothing has been changed in AWS.'
    case 'rejected':
      return `Rejected by ${response.decided_by}. Nothing was changed in AWS.`
    case 'approved':
      return `Approved by ${response.decided_by}; AWSDenyAll is being attached to ${LAB_ROLE}.`
    case 'executed':
      return `AWSDenyAll was attached to ${LAB_ROLE}; it has not been verified yet.`
    case 'verified':
      return `Verified: ${blockedSentence(result)}.`
    case 'failed':
      if (result?.refused || result?.stage === 'capture_state') return `Failed, and this response changed nothing in AWS: ${error}.`
      if (result?.stage === 'execute') return `Failed while attaching AWSDenyAll to ${LAB_ROLE}: ${error}.`
      if (result?.observed) return `Failed: ${blockedSentence(result)}.`
      return `Failed while verifying the quarantine of ${LAB_ROLE}: ${error}.`
    case 'inconclusive':
      return `Inconclusive: AWSDenyAll may be attached to ${LAB_ROLE}, but that it blocks the role could not be confirmed` +
        `${result?.error || result?.reason ? ` (${error})` : ''}. It does not lower the risk score; verify it again.`
    case 'reverted':
      return `Reverted by cleanup or a reset: ${baselineFinding(response.rollback_result?.check)}.`
    case 'rolled_back': {
      const { reason, sent } = response.rollback_result ?? {}
      return `Rolled back: ${baselineFinding({ outcome: 'passed', quarantined: sent?.quarantined })}${reason ? ` (reason: ${reason})` : ''}.`
    }
    default:
      return null
  }
}

// Where undoing a quarantine left the role. `quarantined` is whether AWSDenyAll is still attached.
function baselineFinding(check) {
  if (check?.outcome !== 'passed') return `the state of ${LAB_ROLE} was not confirmed`
  const policy = { true: ' AWSDenyAll stays attached, as it was before the response', false: ' AWSDenyAll was detached' }[check.quarantined]
  return `cal-d4-marker was removed from ${LAB_ROLE} and its baseline was verified${policy ? `;${policy}` : ''}`
}

// An action this dashboard has no wording for: its name, status and recorded error only.
function otherActionWords(response, result) {
  const action = `The action ${response.action ?? 'unknown'}`
  switch (response.status) {
    case 'pending_approval':
      return `${action} is waiting for approval. Nothing has been changed.`
    case 'rejected':
      return `Rejected by ${response.decided_by}. Nothing was changed.`
    case 'approved':
      return `Approved by ${response.decided_by}; it is being applied.`
    case 'executed':
      return `${action} was executed; it has not been verified yet.`
    case 'verified':
      return `Verified: ${checkFinding(result)}.`
    case 'failed':
      return `${action} failed: ${clause(result?.error ?? 'unknown error')}.`
    case 'reverted':
      return `Reverted: ${response.action ?? 'the action'} was undone.${baselineWords(response)}`
    default:
      return `${action} has the status ${response.status ?? 'unknown'}.`
  }
}

// What the baseline check after cleanup or a reset found (Phase 3), as a short clause.
function baselineWords(response) {
  const outcome = response.rollback_result?.check?.outcome
  if (outcome === 'passed') return ' The baseline was checked and confirmed.'
  if (outcome === 'failed') return ' The baseline check did NOT confirm it.'
  if (outcome === 'inconclusive') return ' The baseline could not be checked.'
  return ''
}

// Verification outcome of a response, as recorded by the backend.
export function responseVerification(response) {
  const result = response.verification_result
  if (response.status === 'inconclusive') return { label: 'inconclusive', tone: 'warn' }
  if (!result || result.passed === undefined) return { label: 'not verified', tone: 'neutral' }
  return result.passed ? { label: 'passed', tone: 'ok' } : { label: 'failed', tone: 'crit' }
}

export function auditDetail(row) {
  const detail = row.detail || {}
  switch (row.action) {
    case 'response.requested':
      return `from scenario ${detail.scenario_id}`
    case 'response.approved':
      return detail.decision === 'overridden'
        ? `approved by ${detail.decided_by} as an override of separation of duties${detail.reason ? `: ${detail.reason}` : ''}`
        : `decided by ${detail.decided_by}${detail.reason ? `: ${detail.reason}` : ''}`
    case 'response.rejected':
      return `decided by ${detail.decided_by}${detail.reason ? `: ${detail.reason}` : ''}`
    case 'response.approval_recorded':
      return `${detail.decided_by} approved (${detail.approvals} of ${detail.required})`
    case 'response.verification_inconclusive':
      return detail.reason ?? detail.error ?? 'the check could not tell'
    case 'response.rollback_requested':
      return `reason: ${detail.reason}`
    case 'response.rolled_back':
      return isQuarantine(detail.action) ? 'lab role baseline verified' : 'restored state verified'
    case 'response.rollback_failed':
      return detail.error ?? `restored state not confirmed (${detail.outcome ?? 'failed'})`
    case 'response.cancelled':
    case 'response.skipped':
    case 'response.approval_expired':
      return detail.reason ?? detail.because_status ?? ''
    case 'response.executed':
      if (detail.container) return `${detail.request} ${detail.container} (${detail.container_id})`
      if (detail.sent) return `${detail.request} ${JSON.stringify(detail.sent)}`
      if (isQuarantine(detail.action)) return `${detail.request ?? 'attached'} ${detail.policy ?? 'AWSDenyAll'} on ${detail.role ?? LAB_ROLE}`
      return detail.request ?? ''
    case 'response.verified':
    case 'response.failed':
      return detail.received || detail.observed ? blockedSentence(detail) : detail.error ?? ''
    case 'response.reverted':
      return `by ${detail.trigger}`
    default:
      return ''
  }
}

export function responseResult(result) {
  if (!result) return '—'
  if (result.check === 'container_not_running' && result.received && result.sent) {
    return `${result.passed ? 'passed' : 'failed'}: the test container ${result.sent.container} is ${result.received.running ? 'still running' : 'no longer running'}`
  }
  if ((result.received && result.sent) || result.observed) {
    return `${result.passed ? 'passed' : 'failed'}: ${blockedSentence(result)}`
  }
  return result.passed ? 'passed' : `failed${result.error ? `: ${result.error}` : ''}`
}

// FALCO_ENABLED and the Falco container's state.
export function falcoState(falco) {
  if (!falco) return { tone: 'neutral', label: 'unknown', detail: 'No data' }
  if (!falco.enabled) return { tone: 'neutral', label: 'disabled', detail: 'FALCO_ENABLED=false: container scenarios use Docker events only' }
  if (falco.healthy) return { tone: 'ok', label: 'healthy', detail: 'On and healthy' }
  const state = falco.state ? `${falco.state}${falco.health ? `, ${falco.health}` : ''}` : 'no Falco container; start or reset the lab'
  return { tone: 'crit', label: 'unhealthy', detail: `On but not healthy (${state})` }
}

// TELEMETRY_SOURCE as the backend reports it, with Loki's reachability.
export function telemetryState(telemetry, external = false) {
  // A registered target's telemetry is its signed event feed, whatever TELEMETRY_SOURCE says.
  if (external) return { tone: 'ok', label: 'integration feed', detail: 'The target’s signed security-event feed (checked in Target Management)' }
  if (!telemetry) return { tone: 'neutral', label: 'unknown', detail: 'No data' }
  if (telemetry.source !== 'loki') return { tone: 'ok', label: telemetry.source, detail: `${telemetry.source} (the lab container's logs)` }
  if (telemetry.reachable) return { tone: 'ok', label: 'loki', detail: `Loki at ${telemetry.loki_url} (reachable)` }
  return { tone: 'crit', label: 'loki unreachable', detail: `Loki at ${telemetry.loki_url}: not reachable. ${telemetry.error ?? ''}` }
}

export function targetHealthState(health) {
  if (!health) return { tone: 'neutral', label: 'unknown', detail: 'No data' }
  if (health.healthy) return { tone: 'ok', label: 'healthy', detail: `HTTP ${health.status_code ?? 200}` }
  if (health.reachable) return { tone: 'warn', label: 'unhealthy', detail: `HTTP ${health.status_code}` }
  return { tone: 'crit', label: 'unreachable', detail: health.error ?? 'No answer' }
}

// One word for whether experiments can work in a lab: its own status, unless the
// lab is up but the application in it does not answer properly.
export function labHealth(lab, detail) {
  const status = detail?.status ?? lab?.status
  if (status === 'running' && detail?.target_health && !detail.target_health.healthy) {
    const target = targetHealthState(detail.target_health)
    return { tone: target.tone, label: target.label }
  }
  return { tone: labStatusTone(status), label: status }
}

export function labStatusTone(status) {
  switch (status) {
    case 'running': return 'ok'
    case 'starting': return 'info'
    case 'degraded': return 'warn'
    case 'error': return 'crit'
    default: return 'neutral'
  }
}

export function runStatusTone(status) {
  switch (status) {
    case 'completed': return 'ok'
    case 'cleaned_up': return 'ok'
    case 'pending':
    case 'running': return 'info'
    case 'incomplete': return 'warn'
    case 'failed': return 'crit'
    default: return 'neutral'
  }
}

export function responseStatusTone(status) {
  switch (status) {
    case 'verified':
    case 'rolled_back': return 'ok'
    case 'pending_approval':
    case 'inconclusive': return 'warn'
    case 'approved':
    case 'executed':
    case 'proposed': return 'info'
    case 'failed':
    case 'rollback_failed': return 'crit'
    default: return 'neutral'
  }
}

// A plan's status (derived by the backend from its actions) as a badge tone.
export function planStatusTone(status) {
  switch (status) {
    case 'completed': return 'ok'
    case 'pending_approval':
    case 'partially_completed': return 'warn'
    case 'in_progress':
    case 'draft': return 'info'
    case 'failed': return 'crit'
    default: return 'neutral'
  }
}

// Parse the backend's risk explanation ("+40: reason.") into factors. The
// explanation is the backend's own text; this only splits it into lines.
export function parseRisk(explanation) {
  if (!explanation) return { factors: [], notes: [] }
  const factors = []
  const notes = []
  for (const line of explanation.split('\n')) {
    const match = line.match(/^([+-]\d+): (.*)$/)
    if (match) factors.push({ points: Number(match[1]), reason: match[2].replace(/\.$/, '') })
    else if (line.trim() && !line.startsWith('Risk score:') && !line.startsWith('Level:')) notes.push(line)
  }
  return { factors, notes }
}

// The tone of a risk level name; levels outside the default four fall back to the score.
export function riskLevelTone(level, value) {
  if (['low', 'medium', 'high', 'critical'].includes(level)) return level
  return riskTone(value)
}

export function riskTone(value) {
  if (value === null || value === undefined) return 'neutral'
  if (value >= 75) return 'critical'
  if (value >= 50) return 'high'
  if (value >= 25) return 'medium'
  return 'low'
}

// The Falco container is expected to be down when FALCO_ENABLED=false; the
// backend does not count it against the lab's status then.
export function isUnusedFalco(container, falco) {
  return container.service === 'falco' && falco && !falco.enabled
}

export function containerTone(container) {
  if (container.health === 'healthy') return 'ok'
  if (container.health === 'unhealthy') return 'crit'
  if (container.health === 'starting') return 'info'
  if (container.state === 'running') return 'ok'
  if (container.state === 'exited' || container.state === 'dead') return 'crit'
  return 'neutral'
}

// Severities in order, for sorting.
export const SEV_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }

// The highest severity among an incident's alerts. Incidents carry no
// severity of their own; this is the same input the risk score starts from.
export function highestSeverity(alerts) {
  return alerts.reduce((top, a) => ((SEV_RANK[a.severity] ?? -1) > (SEV_RANK[top] ?? -1) ? a.severity : top), null)
}
