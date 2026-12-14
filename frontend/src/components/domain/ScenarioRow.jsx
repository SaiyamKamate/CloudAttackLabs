import { ChevronRight } from 'lucide-react'
import { humanize } from '../../lib/format.js'

// One scenario in the catalogue. Opening it shows the definition and the Run button.
export default function ScenarioRow({ scenario, selected, onOpen }) {
  return (
    <button className={`scenario-row${selected ? ' selected' : ''}`} onClick={onOpen}>
      <span>
        <span className="sc-name">{scenario.name}</span>
        <span className="sc-desc">{scenario.description}</span>
        <span className="sc-id mono">{scenario.id} · v{scenario.version}</span>
      </span>
      <span className="sc-facts">
        <span>{humanize(scenario.category)}</span>
        <span className="dim">Target: {humanize(scenario.target)}</span>
      </span>
      <ChevronRight size={16} aria-hidden="true" />
    </button>
  )
}
