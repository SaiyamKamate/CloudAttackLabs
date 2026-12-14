import { useState } from 'react'
import { Bell, Check, ChevronDown, ChevronRight, LoaderCircle, LogOut, Menu, Settings, ShieldCheck, Siren } from 'lucide-react'
import { useAuth, usePlatform } from '../../lib/context.js'
import { useDismiss } from '../../lib/hooks.js'
import { ROLE_HELP } from '../../lib/roles.js'
import { backendLabel, backendTone } from '../../lib/nav.js'
import { href, navigate } from '../../lib/router.js'
import { labStatusTone } from '../../lib/describe.js'
import { humanize, shortId } from '../../lib/format.js'
import { Dot } from '../ui/Badges.jsx'
import { ThemeMenu } from '../ui/ThemeSwitcher.jsx'

function LabSelector() {
  const { labs, activeLab, selectLab, labDetail } = usePlatform()
  const [open, setOpen] = useState(false)
  const ref = useDismiss(open, setOpen)

  if (!labs) return <span className="conn">Loading labs…</span>
  if (labs.length === 0) return <a className="btn" href={href('labs')}>Create a lab</a>
  const status = labDetail?.status ?? activeLab?.status

  return (
    <div className="popover-anchor" ref={ref}>
      <button className="btn" onClick={() => setOpen((o) => !o)} aria-haspopup="listbox" aria-expanded={open}
        title={`Active lab: ${activeLab.name} (${humanize(status)})`}>
        <Dot tone={labStatusTone(status)} />
        <span className="env-select-label dim">Lab</span>
        {activeLab.name}
        <ChevronDown size={14} className="dim" />
      </button>
      {open && (
        <div className="popover" role="listbox" aria-label="Active lab">
          <div className="popover-header">Active lab</div>
          {labs.map((lab) => (
            <button
              key={lab.id}
              role="option"
              aria-selected={lab.id === activeLab.id}
              className={`menu-item${lab.id === activeLab.id ? ' selected' : ''}`}
              onClick={() => { selectLab(lab.id); setOpen(false) }}
            >
              <Dot tone={labStatusTone(lab.status)} />
              <span className="fill">
                <div>{lab.name}</div>
                <div className="menu-sub">{humanize(lab.status)} · {lab.environment === 'external' ? 'external target' : lab.environment} · {shortId(lab.id)}</div>
              </span>
              {lab.id === activeLab.id && <Check size={14} className="check" />}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

function Notifications() {
  const { attention, refreshAttention, run, runActive } = usePlatform()
  const [open, setOpen] = useState(false)
  const ref = useDismiss(open, setOpen)
  const count = attention.pending.length + (attention.openIncidents || 0)

  const go = (page, id) => { setOpen(false); navigate(page, id) }

  return (
    <div className="popover-anchor" ref={ref}>
      <button className="icon-btn" onClick={() => { setOpen((o) => !o); if (!open) refreshAttention() }}
        aria-label={`Notifications: ${count} need attention`} title="Notifications" aria-expanded={open}>
        <Bell size={16} />
        {count > 0 && <span className="pip">{count > 99 ? '99+' : count}</span>}
      </button>
      {open && (
        <div className="popover" style={{ width: 340 }}>
          <div className="popover-header">Needs attention</div>
          {runActive && (
            <button className="menu-item" onClick={() => go('scenarios', run.scenario_id)}>
              <LoaderCircle size={14} className="spin" />
              <span><div>Run in progress</div><div className="menu-sub">{run.scenario_id} · {run.status}</div></span>
            </button>
          )}
          {attention.pending.map((response) => (
            <button key={response.id} className="menu-item" onClick={() => go('incidents', response.incident_id)}>
              <ShieldCheck size={14} />
              <span><div>Response awaiting approval</div><div className="menu-sub">{humanize(response.action)} · incident {shortId(response.incident_id)}</div></span>
            </button>
          ))}
          {attention.openIncidents > 0 && (
            <button className="menu-item" onClick={() => go('incidents')}>
              <Siren size={14} />
              <span><div>{attention.openIncidents} open incident{attention.openIncidents > 1 ? 's' : ''}</div><div className="menu-sub">Review on the Incidents page</div></span>
            </button>
          )}
          {count === 0 && !runActive && <div className="menu-item muted" style={{ cursor: 'default' }}>Nothing needs attention.</div>}
        </div>
      )}
    </div>
  )
}

function ProfileMenu() {
  const { user, logout } = useAuth()
  const [open, setOpen] = useState(false)
  const ref = useDismiss(open, setOpen)
  return (
    <div className="popover-anchor" ref={ref}>
      <button className="user-btn" onClick={() => setOpen((o) => !o)} aria-label="User menu" aria-expanded={open}>
        <span className="avatar">{user.username.slice(0, 2)}</span>
        <span className="user-name">{user.username}</span>
        <ChevronDown size={14} className="dim" />
      </button>
      {open && (
        <div className="popover" style={{ width: 280 }}>
          <div style={{ padding: '8px 10px' }}>
            <div className="strong">{user.username}</div>
            <div className="small muted"><span className="cap">{user.role}</span>: {ROLE_HELP[user.role]}. Every action is audited under this name.</div>
          </div>
          <div className="menu-sep" />
          <button className="menu-item" onClick={() => { setOpen(false); navigate('settings') }}><Settings size={14} /> Settings</button>
          <button className="menu-item" onClick={() => { setOpen(false); logout() }}><LogOut size={14} /> Log out</button>
        </div>
      )}
    </div>
  )
}

// crumbs: [{ label, href? }]; the last one is the current page.
export default function TopNavigation({ crumbs, onOpenMobileNav }) {
  const { backend } = usePlatform()
  return (
    <header className="topbar">
      <button className="icon-btn mobile-only" onClick={onOpenMobileNav} aria-label="Open navigation"><Menu size={18} /></button>
      <nav className="breadcrumbs" aria-label="Breadcrumb">
        {crumbs.map((crumb, i) => {
          const last = i === crumbs.length - 1
          return [
            i > 0 && <ChevronRight key={`s${i}`} size={13} aria-hidden="true" />,
            crumb.href && !last
              ? <a key={crumb.label} href={crumb.href}>{crumb.label}</a>
              : <span key={crumb.label} aria-current={last ? 'page' : undefined}>{crumb.label}</span>,
          ]
        })}
      </nav>
      <div className="topbar-actions">
        <span className="conn" style={{ gap: 7 }} title={backend.error || `${backendLabel(backend.state)} at /api/v1`}>
          <Dot tone={backendTone(backend.state)} pulse={backend.state === 'checking'} />
          <span className="conn-text">{backendLabel(backend.state)}</span>
        </span>
        <LabSelector />
        <span className="topbar-divider" />
        <ThemeMenu />
        <Notifications />
        <ProfileMenu />
      </div>
    </header>
  )
}
