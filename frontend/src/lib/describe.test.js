// Run with `npm test` (Node's own test runner). The results below have the shapes the
// backend stores: backend/app/response/{adapters,aws_adapter,engine}.py.
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  auditDetail, blockedSentence, describeParameters, inPlainWords, responseResult, responseTarget, responseVerification,
} from './describe.js'

const STATUSES = [
  'proposed', 'pending_approval', 'approved', 'rejected', 'expired', 'cancelled', 'skipped', 'executed',
  'verified', 'failed', 'inconclusive', 'reverted', 'rolled_back', 'rollback_failed',
]
const ROLE = 'the AWS IAM lab role /cal-d4/cal-d4-lab'
const SHOPCLOUD_WORDS = /shopcloud|login|rate limit|429|container|account|undefined|null|NaN/i

// --- AWS IAM role quarantine ---------------------------------------------------------------
const quarantine = (status, extra = {}) => ({
  action: 'quarantine_iam_role', parameters: {}, status, decided_by: 'approver', verification_result: null, ...extra,
})
const contained = {
  check: 'lab_role_quarantined', passed: true, read_as: 'cal-d4-monitor',
  monitor_read: { attached: true, state: {}, error: null },
  observed: { awsdenyall_attached: true, marker_present: true, baseline_ok: true, attached: [], inline: [] },
  probes: { expected: { P1: 'deny', P2: 'deny', P3: 'deny' }, observed: { P1: 'deny', P2: 'deny', P3: 'deny' }, tries: 1, error: null },
}

describe('AWS IAM role quarantine', () => {
  test('names the AWS role as the target and the policy as the change', () => {
    assert.equal(responseTarget(quarantine('pending_approval')), 'AWS IAM lab role /cal-d4/cal-d4-lab')
    assert.equal(
      describeParameters(quarantine('pending_approval')),
      `attach the AWS-managed policy AWSDenyAll, which denies every action, to ${ROLE}`,
    )
  })

  test('before verification', () => {
    assert.equal(inPlainWords(quarantine('pending_approval')), 'Waiting for approval. Nothing has been changed in AWS.')
    assert.equal(inPlainWords(quarantine('rejected')), 'Rejected by approver. Nothing was changed in AWS.')
    assert.equal(inPlainWords(quarantine('approved')), `Approved by approver; AWSDenyAll is being attached to ${ROLE}.`)
    assert.equal(inPlainWords(quarantine('executed')), `AWSDenyAll was attached to ${ROLE}; it has not been verified yet.`)
  })

  test('verified: uses the AWS result, which has no blocked login count', () => {
    const finding = `AWSDenyAll is attached to ${ROLE}, and all 3 test calls made as that role were denied`
    const response = quarantine('verified', { verification_result: contained })
    assert.equal(inPlainWords(response), `Verified: ${finding}.`)
    assert.equal(responseResult(contained), `passed: ${finding}`)
    assert.deepEqual(responseVerification(response), { label: 'passed', tone: 'ok' })
  })

  test('verified with a missing or partial result does not claim what was not recorded', () => {
    assert.equal(inPlainWords(quarantine('verified')), 'Verified: the check has no recorded details.')
    assert.equal(
      inPlainWords(quarantine('verified', { verification_result: { check: 'lab_role_quarantined', passed: true } })),
      'Verified: the check lab_role_quarantined passed.',
    )
  })

  test('failed execution', () => {
    const failed = (verification_result) => inPlainWords(quarantine('failed', { verification_result }))
    assert.equal(
      failed({ stage: 'execute', passed: false, error: 'AttachRolePolicy failed (AccessDenied); whether it was applied is unknown' }),
      `Failed while attaching AWSDenyAll to ${ROLE}: AttachRolePolicy failed (AccessDenied); whether it was applied is unknown.`,
    )
    assert.equal(
      failed({ stage: 'execute', passed: false, refused: true, error: 'AWSDenyAll was attached by someone else.' }),
      'Failed, and this response changed nothing in AWS: AWSDenyAll was attached by someone else.',
    )
    assert.match(failed({ stage: 'capture_state', passed: false, error: 'no state' }), /changed nothing in AWS: no state\.$/)
    assert.match(failed(null), /unknown error/)
  })

  test('failed verification says what was found', () => {
    const failed = (changes) => inPlainWords(quarantine('failed', { verification_result: { ...contained, passed: false, ...changes } }))
    assert.equal(
      failed({ observed: { awsdenyall_attached: false }, probes: undefined, error: 'AWSDenyAll is not attached' }),
      `Failed: AWSDenyAll is NOT attached to ${ROLE}.`,
    )
    assert.equal(
      failed({ probes: { observed: { P1: 'allow', P2: 'deny', P3: 'deny' } } }),
      `Failed: AWSDenyAll is attached to ${ROLE}, but 1 of 3 test calls made as that role were NOT denied (P1: allow).`,
    )
  })

  test('inconclusive', () => {
    const response = quarantine('inconclusive', { verification_result: { check: 'lab_role_quarantined', passed: false, error: 'timed out.' } })
    assert.equal(
      inPlainWords(response),
      `Inconclusive: AWSDenyAll may be attached to ${ROLE}, but that it blocks the role could not be confirmed (timed out). ` +
        'It does not lower the risk score; verify it again.',
    )
    assert.equal(responseVerification(response).label, 'inconclusive')
  })

  test('reverted by cleanup', () => {
    const reverted = (check) => inPlainWords(quarantine('reverted', { verification_result: contained, rollback_result: { by: 'cleanup:manual', check } }))
    assert.equal(
      reverted({ outcome: 'passed', quarantined: false }),
      `Reverted by cleanup or a reset: cal-d4-marker was removed from ${ROLE} and its baseline was verified; AWSDenyAll was detached.`,
    )
    assert.equal(reverted(null), `Reverted by cleanup or a reset: the state of ${ROLE} was not confirmed.`)
  })

  test('rolled back: ends at the baseline, not at the state from before', () => {
    const rolledBack = (sent) => inPlainWords(quarantine('rolled_back', { rollback_result: { verified: true, reason: 'demo over', sent } }))
    assert.equal(
      rolledBack({ quarantined: false, lifted: true }),
      `Rolled back: cal-d4-marker was removed from ${ROLE} and its baseline was verified; AWSDenyAll was detached (reason: demo over).`,
    )
    assert.match(rolledBack({ quarantined: true }), /AWSDenyAll stays attached, as it was before the response/)
    assert.doesNotMatch(rolledBack(undefined), /detached|stays attached/)
  })

  test('failed rollback keeps the error and warns that the change may remain', () => {
    const text = inPlainWords(quarantine('rollback_failed', { rollback_result: { verified: false, error: 'ownership_pending' } }))
    assert.match(text, /ownership_pending.*may still be in effect/)
  })

  test('audit trail', () => {
    const row = (action, detail) => auditDetail({ action, detail: { action: 'quarantine_iam_role', ...detail } })
    assert.equal(
      row('response.executed', { request: 'iam:AttachRolePolicy', policy: 'AWSDenyAll', role: '/cal-d4/cal-d4-lab' }),
      'iam:AttachRolePolicy AWSDenyAll on /cal-d4/cal-d4-lab',
    )
    assert.match(row('response.verified', contained), /all 3 test calls made as that role were denied/)
    assert.equal(row('response.failed', { stage: 'execute', error: 'AccessDenied' }), 'AccessDenied')
    assert.equal(row('response.rolled_back', {}), 'lab role baseline verified')
  })

  test('no stage uses ShopCloud wording or prints a missing value', () => {
    for (const status of STATUSES) {
      for (const verification_result of [null, {}, contained]) {
        assert.doesNotMatch(inPlainWords(quarantine(status, { verification_result })), SHOPCLOUD_WORDS, status)
      }
    }
  })
})

// --- actions and checks this dashboard does not know ---------------------------------------
describe('unknown response types', () => {
  const unknown = (status, extra = {}) => ({ action: 'isolate_vm', status, decided_by: 'approver', ...extra })

  test('never throw, never use ShopCloud wording and never print a missing value', () => {
    const results = [undefined, null, {}, { check: 'vm_isolated', passed: true }, { check: 'vm_isolated', passed: true, received: {}, sent: {} }, { passed: false, error: 'boom' }]
    for (const status of [...STATUSES, 'some_new_status']) {
      for (const verification_result of results) {
        const response = unknown(status, { verification_result })
        const text = inPlainWords(response)
        assert.ok(text, status)
        for (const words of [text, describeParameters(response), responseTarget(response), responseResult(verification_result), blockedSentence(verification_result)]) {
          assert.doesNotMatch(words, SHOPCLOUD_WORDS, status)
        }
        assert.ok(responseVerification(response).label)
      }
    }
  })

  test('say what is known', () => {
    assert.equal(describeParameters(unknown('pending_approval')), 'run the action isolate_vm')
    assert.equal(responseTarget(unknown('verified')), 'Target not described')
    assert.equal(responseTarget(unknown('verified', { impact: { resource: 'VM 12' } })), 'VM 12')
    assert.equal(inPlainWords(unknown('verified', { verification_result: { check: 'vm_isolated', passed: true } })), 'Verified: the check vm_isolated passed.')
    assert.equal(inPlainWords(unknown('failed', { verification_result: { error: 'boom' } })), 'The action isolate_vm failed: boom.')
  })

  test('audit rows do not throw', () => {
    for (const action of ['response.executed', 'response.verified', 'response.failed', 'response.rolled_back', 'response.other']) {
      for (const detail of [null, {}, { action: 'isolate_vm', received: {} }, { request: 'isolate' }]) {
        assert.doesNotMatch(auditDetail({ action, detail }), SHOPCLOUD_WORDS)
      }
    }
  })
})

// --- wording that must not change ----------------------------------------------------------
describe('existing responses', () => {
  const limit = (status, extra = {}) => ({
    action: 'temporary_rate_limit', parameters: { max_attempts: 5, window_seconds: 60 }, status, decided_by: 'approver', ...extra,
  })
  const blocked = { check: 'login_returns_429', passed: true, sent: { attempts: 7 }, received: { blocked_429: 2, expected_blocked: 2, statuses: [401, 429] } }

  test('login rate limit', () => {
    assert.equal(responseTarget(limit('verified')), 'ShopCloud login')
    assert.equal(describeParameters(limit('verified')), 'at most 5 login attempts per 60 seconds')
    assert.equal(inPlainWords(limit('pending_approval')), 'Waiting for approval. Nothing has been changed on ShopCloud.')
    assert.equal(inPlainWords(limit('rejected')), 'Rejected by approver. ShopCloud was not changed.')
    assert.equal(inPlainWords(limit('approved')), 'Approved by approver; it is being applied.')
    assert.equal(inPlainWords(limit('executed')), 'The rate limit is applied on ShopCloud; it has not been verified yet.')
    assert.equal(inPlainWords(limit('verified', { verification_result: blocked })), 'Verified: 2 of 7 follow-up logins were blocked with 429.')
    assert.equal(
      inPlainWords(limit('failed', { verification_result: blocked })),
      'Failed: 2 of 7 follow-up logins were blocked with 429; the 2 sent beyond the limit should all have been.',
    )
    assert.equal(inPlainWords(limit('failed', { verification_result: { stage: 'execute', error: 'no answer' } })), 'Failed while trying to apply the rate limit: no answer')
    assert.equal(
      inPlainWords(limit('reverted', { verification_result: blocked, rollback_result: { check: { outcome: 'passed' } } })),
      'Reverted: the rate limit is off again. The baseline was checked and confirmed. Before that it was verified: 2 of 7 follow-up logins were blocked with 429.',
    )
    assert.equal(
      inPlainWords(limit('rolled_back', { rollback_result: { reason: 'test' } })),
      'Rolled back: the state from before the action was restored and verified (reason: test).',
    )
    assert.equal(responseResult(blocked), 'passed: 2 of 7 follow-up logins were blocked with 429')
  })

  test('container stop', () => {
    const stop = (status, extra = {}) => ({ action: 'stop_container', parameters: { target: 'test_container', container_id: 'abc' }, status, decided_by: 'approver', ...extra })
    const stopped = { check: 'container_not_running', passed: true, sent: { container: 'lab-test' }, received: { running: false } }
    assert.equal(responseTarget(stop('verified')), 'test_container (abc)')
    assert.equal(describeParameters(stop('verified')), 'stop the test container abc (test_container)')
    assert.equal(inPlainWords(stop('pending_approval')), 'Waiting for approval. Nothing has been changed on the test container.')
    assert.equal(inPlainWords(stop('executed')), 'The test container was stopped; it has not been verified yet.')
    assert.equal(inPlainWords(stop('verified', { verification_result: stopped })), 'Verified: the test container lab-test is no longer running.')
    assert.equal(inPlainWords(stop('failed', { verification_result: { refused: true, error: 'not the lab container' } })), 'Refused, nothing was stopped: not the lab container')
    assert.equal(responseResult(stopped), 'passed: the test container lab-test is no longer running')
  })

  test('account suspension', () => {
    const result = {
      check: 'login_refused_account_disabled', passed: true, sent: { username: 'lab_restricted' },
      received: { account: { disabled: true, active_sessions: 0 }, login_status: 403 },
    }
    const response = { action: 'suspend_test_account', parameters: { username: 'lab_restricted' }, status: 'verified', verification_result: result }
    assert.equal(responseTarget(response), 'ShopCloud account lab_restricted')
    assert.match(inPlainWords(response), /^Verified: ShopCloud reports lab_restricted as suspended with 0 active session/)
    assert.match(responseResult(result), /^passed: ShopCloud reports lab_restricted as suspended/)
  })
})
