import { useMemo, useState } from 'react'
import { Search } from 'lucide-react'
import { api } from '../api.js'
import { useApi } from '../lib/hooks.js'
import { countBy } from '../lib/data.js'
import { SEV_RANK } from '../lib/describe.js'
import { fmt, shortId } from '../lib/format.js'
import { href, navigate } from '../lib/router.js'
import { PageHeader, Panel, RefreshButton, Segmented } from '../components/ui/Layout.jsx'
import { SeverityBadge } from '../components/ui/Badges.jsx'
import { EmptyState, ErrorState } from '../components/ui/States.jsx'
import DataTable from '../components/ui/DataTable.jsx'
import FilterCount from '../components/ui/FilterCount.jsx'
import AlertDetailDrawer from '../components/domain/AlertDetailDrawer.jsx'

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']

// Every alert the detection engine raised (GET /alerts), filterable, with an
// investigation drawer per alert.
export default function AlertsPage({ selectedId }) {
  const alerts = useApi(() => api.listAlerts(), [])
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('')
  const [rule, setRule] = useState('')
  const [linked, setLinked] = useState('')

  const all = useMemo(() => alerts.data ?? [], [alerts.data])
  const rules = useMemo(() => [...new Set(all.map((a) => a.rule_id))].sort(), [all])
  const bySeverity = countBy(all, (a) => a.severity)

  const rows = useMemo(() => {
    const term = search.trim().toLowerCase()
    return all.filter((a) =>
      (!severity || a.severity === severity) &&
      (!rule || a.rule_id === rule) &&
      (!linked || (linked === 'linked' ? a.incident_id : !a.incident_id)) &&
      (!term || [a.title, a.rule_id, a.description, a.id, a.run_id].some((v) => v && String(v).toLowerCase().includes(term))),
    )
  }, [all, search, severity, rule, linked])

  const filtered = Boolean(search || severity || rule || linked)
  const clear = () => { setSearch(''); setSeverity(''); setRule(''); setLinked('') }

  return (
    <>
      <PageHeader
        title="Detection & Alerts"
        subtitle="Alerts raised when a run’s telemetry matched a detection rule. Detection runs once the attack script has ended. Open an alert to inspect its evidence."
        actions={<RefreshButton onClick={alerts.reload} refreshing={alerts.refreshing} />}
      />

      <Panel flush>
        <div className="filters">
          <Segmented label="Severity" value={severity} onChange={setSeverity} options={[
            { value: '', label: 'All', count: all.length },
            ...SEVERITIES.filter((s) => s !== 'info' || bySeverity[s]).map((s) => ({ value: s, label: s[0].toUpperCase() + s.slice(1), count: bySeverity[s] || 0 })),
          ]} />
          <div className="search">
            <Search size={14} />
            <input className="input" placeholder="Search title, rule, description, ID…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search alerts" />
          </div>
          <select className="select" value={rule} onChange={(e) => setRule(e.target.value)} aria-label="Rule">
            <option value="">All rules</option>
            {rules.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
          <select className="select" value={linked} onChange={(e) => setLinked(e.target.value)} aria-label="Incident link">
            <option value="">With or without incident</option>
            <option value="linked">Linked to an incident</option>
            <option value="unlinked">No incident</option>
          </select>
          <FilterCount shown={rows.length} total={all.length} onClear={filtered && clear} />
        </div>
        {alerts.error && !alerts.data ? <ErrorState message={alerts.error} onRetry={alerts.reload} /> : (
          <DataTable
            loading={alerts.loading}
            rows={rows}
            rowKey={(a) => a.id}
            selectedKey={selectedId}
            onRowClick={(a) => navigate('alerts', a.id)}
            initialSort={{ key: 'created_at', dir: 'desc' }}
            empty={<EmptyState compact title={all.length ? 'No alerts match the filters' : 'No alerts yet'} message={all.length ? undefined : 'Run a scenario to generate telemetry and detections.'} />}
            columns={[
              { key: 'severity', header: 'Severity', render: (a) => <SeverityBadge severity={a.severity} />, sortValue: (a) => SEV_RANK[a.severity] ?? -1 },
              {
                key: 'title',
                header: 'Alert',
                wrap: true,
                render: (a) => <><div className="cell-title">{a.title}</div><div className="cell-sub mono">{a.rule_id}</div></>,
                sortValue: (a) => a.title,
              },
              { key: 'event_count', header: 'Events', num: true, sortValue: (a) => a.event_count },
              {
                key: 'first',
                header: 'First to last event',
                render: (a) => <><div className="cell-time">{fmt(a.first_event_at)}</div><div className="cell-sub num-text">to {fmt(a.last_event_at)}</div></>,
                sortValue: (a) => a.first_event_at,
              },
              {
                key: 'incident',
                header: 'Incident',
                render: (a) => a.incident_id
                  ? <a href={href('incidents', a.incident_id)} onClick={(e) => e.stopPropagation()} className="mono">{shortId(a.incident_id)}</a>
                  : <span className="dim">—</span>,
              },
              { key: 'created_at', header: 'Alert raised', render: (a) => <span className="cell-time">{fmt(a.created_at)}</span>, sortValue: (a) => a.created_at },
            ]}
          />
        )}
      </Panel>

      {selectedId && <AlertDetailDrawer alertId={selectedId} onClose={() => navigate('alerts')} />}
    </>
  )
}
