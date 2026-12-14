import { PanelLeftClose, PanelLeftOpen, Settings } from 'lucide-react'
import { NAV } from '../../lib/nav.js'
import { href } from '../../lib/router.js'
import { usePlatform } from '../../lib/context.js'
import Brand from '../ui/Brand.jsx'

export default function AppSidebar({ page, collapsed, onToggle, onNavigate }) {
  const { attention, runActive } = usePlatform()
  const counts = {
    incidents: attention.openIncidents ? { value: attention.openIncidents, title: 'open incidents' } : null,
    responses: attention.pending.length ? { value: attention.pending.length, title: 'responses awaiting approval', attn: true } : null,
    scenarios: runActive ? { value: 'running', title: 'a run is in progress' } : null,
  }

  const item = ({ key, label, icon: Icon }) => (
    <a
      key={key}
      href={href(key)}
      className={`nav-item${page === key ? ' active' : ''}`}
      title={collapsed ? label : undefined}
      aria-label={label}
      onClick={onNavigate}
      aria-current={page === key ? 'page' : undefined}
    >
      <Icon size={16} />
      <span className="nav-label">{label}</span>
      {counts[key] && <span className={`nav-count${counts[key].attn ? ' attn' : ''}`} title={counts[key].title}>{counts[key].value}</span>}
    </a>
  )

  return (
    <aside className="sidebar" aria-label="Main navigation">
      <a className="sidebar-brand" href={href('overview')} onClick={onNavigate} aria-label="CloudAttackLab overview"><Brand /></a>
      <nav className="sidebar-nav">
        {NAV.map((entry) => (entry.section ? <div key={entry.section} className="nav-section-label">{entry.section}</div> : item(entry)))}
      </nav>
      <div className="sidebar-footer">
        {item({ key: 'settings', label: 'Settings', icon: Settings })}
        <button className="nav-item desktop-only" onClick={onToggle} title={collapsed ? 'Expand sidebar' : undefined} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}>
          {collapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
          <span className="nav-label">Collapse</span>
        </button>
      </div>
    </aside>
  )
}
