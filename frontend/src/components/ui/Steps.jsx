import { AlertTriangle, CheckCircle2, Circle, CircleDot, XCircle } from 'lucide-react'

const ICONS = { done: CheckCircle2, active: CircleDot, warn: AlertTriangle, fail: XCircle, none: Circle }

// The stages something goes through, in order, with where it stands.
// steps: [{ name, state: done | active | warn | fail | none, value, sub }]
export default function Steps({ steps, small = false }) {
  return (
    <div className="steps-box">
      <div className={`steps${small ? ' small' : ''}`}>
        {steps.map((step) => {
          const Icon = ICONS[step.state] || Circle
          return (
            <div key={step.name} className={`step ${step.state}`}>
              <Icon size={15} aria-hidden="true" />
              <div className="fill">
                <div className="step-name">{step.name}</div>
                <div className="step-value" title={typeof step.value === 'string' ? step.value : undefined}>{step.value}</div>
                {step.sub && <div className="step-sub" title={typeof step.sub === 'string' ? step.sub : undefined}>{step.sub}</div>}
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
