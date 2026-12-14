import { useState } from 'react'
import { Check, Monitor, Moon, Sun } from 'lucide-react'
import { useDismiss } from '../../lib/hooks.js'
import { setTheme, useTheme } from '../../lib/theme.js'
import { Segmented } from './Layout.jsx'

const OPTIONS = [
  { value: 'light', label: 'Light', icon: Sun },
  { value: 'dark', label: 'Dark', icon: Moon },
  { value: 'system', label: 'System', icon: Monitor },
]

// The theme menu in the top bar and on the login page.
export function ThemeMenu() {
  const { preference, theme } = useTheme()
  const [open, setOpen] = useState(false)
  const ref = useDismiss(open, setOpen)
  const Icon = theme === 'dark' ? Moon : Sun
  return (
    <div className="popover-anchor" ref={ref}>
      <button className="icon-btn" onClick={() => setOpen((o) => !o)} aria-label={`Theme: ${preference}`} title="Theme"
        aria-haspopup="menu" aria-expanded={open}>
        <Icon size={16} />
      </button>
      {open && (
        <div className="popover" role="menu">
          <div className="popover-header">Theme</div>
          {OPTIONS.map((option) => (
            <button key={option.value} role="menuitemradio" aria-checked={preference === option.value}
              className={`menu-item${preference === option.value ? ' selected' : ''}`}
              onClick={() => { setTheme(option.value); setOpen(false) }}>
              <option.icon size={14} />
              <span>{option.label}</span>
              {preference === option.value && <Check size={14} className="check" />}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

// The same choice as a row of buttons, for Settings.
export function ThemeChoice() {
  const { preference } = useTheme()
  return <Segmented label="Theme" options={OPTIONS} value={preference} onChange={setTheme} />
}
