// The one place the dashboard talks to the backend. No page calls fetch directly.
//
// Paths are relative ("/api/v1/..."), so in development Vite's proxy forwards
// them to the backend and in the container nginx does the same. All times are
// UTC and all bodies are JSON (see docs/api-contract.md).
//
// Login: the session is an HttpOnly cookie set by POST /auth/login, which the
// browser sends by itself (same origin). Requests that change something also
// send the CSRF token from the readable `cal_csrf` cookie in X-CSRF-Token.
// A 401 from any endpoint means the session ended: the app shows the login.

const BASE = '/api/v1'
const SAFE = ['GET', 'HEAD', 'OPTIONS']
export const SESSION_ENDED = 'cal:session-ended'

function csrfToken() {
  const match = document.cookie.split('; ').find((c) => c.startsWith('cal_csrf='))
  return match ? decodeURIComponent(match.slice('cal_csrf='.length)) : ''
}

// Thrown for anything that goes wrong: a network failure or a 4xx/5xx body.
export class ApiError extends Error {
  constructor(message, { status = null, code = null } = {}) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
  }
}

async function request(path, { method = 'GET', body } = {}) {
  let response
  const headers = {}
  if (body) headers['Content-Type'] = 'application/json'
  if (!SAFE.includes(method)) headers['X-CSRF-Token'] = csrfToken()
  try {
    response = await fetch(BASE + path, {
      method,
      headers,
      credentials: 'same-origin',
      body: body ? JSON.stringify(body) : undefined,
    })
  } catch {
    // fetch only rejects when the request never got an answer.
    throw new ApiError('Cannot reach the backend. Is it running on 127.0.0.1:8000?')
  }

  let data = null
  const text = await response.text()
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = null
    }
  }

  if (response.status === 401 && path !== '/auth/login') {
    window.dispatchEvent(new Event(SESSION_ENDED))
  }
  if (!response.ok) {
    // The backend's error shape is { error, detail }.
    const detail = (data && (data.detail || data.error)) || `Request failed (HTTP ${response.status})`
    throw new ApiError(detail, { status: response.status, code: data && data.error })
  }
  return data
}

export const api = {
  // Health: the backend answers and can reach its database (no login needed).
  getHealth: () => request('/health'),

  // Login and users. Roles: viewer < operator < approver < admin.
  login: (username, password) => request('/auth/login', { method: 'POST', body: { username, password } }),
  logout: () => request('/auth/logout', { method: 'POST' }),
  me: () => request('/auth/me'),
  listUsers: () => request('/users'),
  createUser: (body) => request('/users', { method: 'POST', body }),
  updateUser: (userId, body) => request(`/users/${userId}`, { method: 'PATCH', body }),

  // Labs
  listLabs: () => request('/labs'),
  createLab: (name, target = 'shopcloud') => request('/labs', { method: 'POST', body: { name, target } }),
  getLab: (labId) => request(`/labs/${labId}`),
  startLab: (labId) => request(`/labs/${labId}/start`, { method: 'POST' }),
  stopLab: (labId) => request(`/labs/${labId}/stop`, { method: 'POST' }),
  resetLab: (labId) => request(`/labs/${labId}/reset`, { method: 'POST' }),

  // Scenarios and runs
  listScenarios: () => request('/scenarios'),
  getScenario: (scenarioId) => request(`/scenarios/${scenarioId}`),
  startRun: (labId, scenarioId) => request(`/labs/${labId}/runs`, { method: 'POST', body: { scenario_id: scenarioId } }),
  getRun: (runId) => request(`/runs/${runId}`),
  cleanupRun: (runId) => request(`/runs/${runId}/cleanup`, { method: 'POST' }),
  getRunReport: (runId) => request(`/runs/${runId}/report`),

  // Events and alerts. GET /events returns oldest first, at most 1000 per call;
  // its filters are run_id, event_type, since and limit.
  listEvents: (params = {}) => request('/events' + query(params)),
  getEvent: (eventId) => request(`/events/${eventId}`),
  listAlerts: (params = {}) => request('/alerts' + query(params)),
  getAlert: (alertId) => request(`/alerts/${alertId}`),

  // Incidents and response actions. The request and decision calls send no body:
  // the action and its parameters come from the scenario, on the backend.
  listIncidents: (params = {}) => request('/incidents' + query(params)),
  getIncident: (incidentId) => request(`/incidents/${incidentId}`),
  closeIncident: (incidentId) => request(`/incidents/${incidentId}/close`, { method: 'POST' }),
  // Risk (Phase 2): the model, a summary, an incident's history (its trend) and reassessment.
  getRiskModel: () => request('/risk/model'),
  getRiskSummary: () => request('/risk/summary'),
  getIncidentRisk: (incidentId) => request(`/incidents/${incidentId}/risk`),
  reassessIncidentRisk: (incidentId) => request(`/incidents/${incidentId}/risk/reassess`, { method: 'POST' }),
  reassessOpenIncidents: () => request('/risk/reassess', { method: 'POST' }),
  requestResponse: (incidentId) => request(`/incidents/${incidentId}/responses`, { method: 'POST' }),
  approveResponse: (responseId, reason) => request(`/responses/${responseId}/approve`, withReason(reason)),
  rejectResponse: (responseId, reason) => request(`/responses/${responseId}/reject`, withReason(reason)),
  // Response engine (Phase 3): list, recommendations, plans, re-verify, rollback, policy.
  listResponses: (params = {}) => request('/responses' + query(params)),
  getRecommendations: (incidentId) => request(`/incidents/${incidentId}/recommendations`),
  generateRecommendations: (incidentId) => request(`/incidents/${incidentId}/recommendations`, { method: 'POST' }),
  listIncidentPlans: (incidentId) => request(`/incidents/${incidentId}/plans`),
  createPlan: (incidentId, recommendationIds) => request(`/incidents/${incidentId}/plans`, {
    method: 'POST', body: { recommendation_ids: recommendationIds },
  }),
  getPlan: (planId) => request(`/plans/${planId}`),
  submitPlan: (planId) => request(`/plans/${planId}/submit`, { method: 'POST' }),
  approvePlan: (planId, reason) => request(`/plans/${planId}/approve`, withReason(reason)),
  rejectPlan: (planId, reason) => request(`/plans/${planId}/reject`, withReason(reason)),
  cancelPlan: (planId, reason) => request(`/plans/${planId}/cancel`, withReason(reason)),
  reverifyResponse: (responseId) => request(`/responses/${responseId}/reverify`, { method: 'POST' }),
  rollbackResponse: (responseId, reason) => request(`/responses/${responseId}/rollback`, withReason(reason)),
  getResponsePolicy: () => request('/response/policy'),
  getResponse: (responseId) => request(`/responses/${responseId}`),

  // Audit
  listAudit: (params = {}) => request('/audit' + query(params)),

  // Target Management: applications registered by URL that run outside the
  // platform, through a connector (ShopCloud integration, plain HTTP). The
  // secrets are sent once and never returned.
  listConnectors: () => request('/targets/connectors'),
  listTargets: () => request('/targets'),
  getTarget: (targetId) => request(`/targets/${targetId}`),
  registerTarget: (body) => request('/targets', { method: 'POST', body }),
  verifyTarget: (targetId) => request(`/targets/${targetId}/verify`, { method: 'POST' }),
  verifyTargetTelemetry: (targetId) => request(`/targets/${targetId}/verify-telemetry`, { method: 'POST' }),
  checkTargetHealth: (targetId) => request(`/targets/${targetId}/health`, { method: 'POST' }),
  authorizeTarget: (targetId, body) => request(`/targets/${targetId}/authorizations`, { method: 'POST', body }),
  revokeAuthorization: (targetId, authorizationId) =>
    request(`/targets/${targetId}/authorizations/${authorizationId}/revoke`, { method: 'POST' }),
}

// A POST whose only body is an optional reason (approve, reject, cancel, rollback).
function withReason(reason) {
  return { method: 'POST', body: reason ? { reason } : undefined }  // request() encodes it
}

function query(params) {
  const pairs = Object.entries(params).filter(([, value]) => value !== undefined && value !== null)
  return pairs.length ? '?' + new URLSearchParams(pairs).toString() : ''
}
