import { AlertTriangle, Ban, CheckCircle2, CircleDot, Clock, MinusCircle, Undo2, XCircle } from 'lucide-react'
import { humanize } from '../../lib/format.js'

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']

// The severity of an event or alert: a filled label. An incident's risk level is
// a different thing and looks different (RiskLevel).
export function SeverityBadge({ severity }) {
  const value = SEVERITIES.includes(severity) ? severity : 'neutral'
  return <span className={`sev sev-${value}`}>{severity || 'unknown'}</span>
}

const TONE_ICONS = { ok: CheckCircle2, warn: AlertTriangle, crit: XCircle, info: CircleDot, neutral: MinusCircle }

// Statuses that share a tone with others but mean something of their own.
const STATUS_ICONS = {
  pending: Clock,
  pending_approval: Clock,
  proposed: Clock,
  rejected: Ban,
  cancelled: Ban,
  skipped: Ban,
  expired: Clock,
  reverted: Undo2,
  rolled_back: Undo2,
  open: CircleDot,
}

// A status: an icon and a word in the tone's colour. tone: ok | warn | crit | info | neutral.
// `boxed` is for the one status that heads a page or panel.
export function StatusBadge({ tone = 'neutral', children, boxed = false }) {
  const Icon = STATUS_ICONS[children] || TONE_ICONS[tone] || MinusCircle
  return (
    <span className={`status tone-${tone}${boxed ? ' boxed' : ''}`}>
      <Icon size={14} aria-hidden="true" />
      <span className="status-label">{typeof children === 'string' ? humanize(children) : children}</span>
    </span>
  )
}

// An incident's risk level from its score, worded "High risk" so it is not read
// as an alert severity.
export function RiskLevel({ level, tone, suffix = ' risk' }) {
  return <span className={`risk-level ${tone}`}><span className="cap">{level}{suffix}</span></span>
}

// A plain fact: a source, a type, a target.
export function Tag({ children, mono = false, title }) {
  return <span className={`tag${mono ? ' mono' : ''}`} title={title}>{children}</span>
}

// Only a dot, for tight places. Always beside or titled with its words.
export function Dot({ tone = 'neutral', pulse = false }) {
  return <span className={`dot ${tone}${pulse ? ' pulse' : ''}`} aria-hidden="true" />
}
