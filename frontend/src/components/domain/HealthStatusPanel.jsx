import { StatusBadge } from '../ui/Badges.jsx'
import { containerTone, falcoState, isUnusedFalco, labStatusTone, targetHealthState, telemetryState } from '../../lib/describe.js'
import { backendLabel, backendTone } from '../../lib/nav.js'

// One line per health signal the backend reports for a lab. Every value comes
// from GET /labs/{id} (and GET /health for the backend). `columns` lays the
// lines out side by side for a full-width panel.
export default function HealthStatusPanel({ lab, detail, backend, columns = false }) {
  const allContainers = detail?.containers ?? []
  const containers = allContainers.filter((c) => !isUnusedFalco(c, detail?.falco))
  const skipped = allContainers.length - containers.length
  const healthy = containers.filter((c) => containerTone(c) === 'ok').length
  const target = targetHealthState(detail?.target_health)
  const falco = falcoState(detail?.falco)
  const external = lab?.environment === 'external'
  const telemetry = telemetryState(detail?.telemetry, external)
  const status = detail?.status ?? lab?.status
  const unknown = { tone: 'neutral', label: 'no data', detail: '' }

  const rows = [
    backend && { name: 'Backend API', tone: backendTone(backend.state), label: backend.state, detail: backend.error || backendLabel(backend.state) },
    lab
      ? { name: 'Lab', tone: labStatusTone(status), label: status, detail: detail?.status_detail || `${lab.name}, ${lab.environment}` }
      : { name: 'Lab', tone: 'neutral', label: 'no lab', detail: 'Create a lab to begin' },
    { name: 'ShopCloud', ...(detail ? target : unknown) },
    !external && {
      name: 'Containers',
      tone: !containers.length ? 'neutral' : healthy === containers.length ? 'ok' : 'warn',
      label: detail ? `${healthy} of ${containers.length} up` : 'no data',
      detail: containers.length ? `${containers.map((c) => c.service).join(', ')}${skipped ? '; falco not used' : ''}` : detail ? 'No containers' : '',
    },
    { name: 'Falco', ...(detail ? falco : unknown) },
    { name: 'Telemetry source', ...(detail ? telemetry : unknown) },
    detail?.target_url && {
      name: 'Target URL',
      tone: detail.target_url.allowed ? 'ok' : 'crit',
      label: detail.target_url.allowed ? 'allowed' : 'refused',
      detail: detail.target_url.url,
    },
  ].filter(Boolean)

  return (
    <ul className={`health-list${columns ? ' columns' : ''}`}>
      {rows.map((row) => (
        <li key={row.name}>
          <span className="health-name">{row.name}</span>
          <span>
            <StatusBadge tone={row.tone}>{row.label}</StatusBadge>
            {row.detail && <div className="health-detail">{row.detail}</div>}
          </span>
        </li>
      ))}
    </ul>
  )
}
