// Chart colours per run status and severity, from the design tokens.
export const SERIES_COLOURS = {
  completed: 'var(--status-ok)',
  cleaned_up: 'var(--status-neutral)',
  incomplete: 'var(--status-warn)',
  failed: 'var(--status-crit)',
  running: 'var(--status-info)',
  pending: 'var(--status-info)',
  critical: 'var(--sev-critical)',
  high: 'var(--sev-high)',
  medium: 'var(--sev-medium)',
  low: 'var(--sev-low)',
  info: 'var(--sev-info)',
}
