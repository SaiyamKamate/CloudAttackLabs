import { CheckCircle2, Info, X, XCircle } from 'lucide-react'

const ICONS = { success: CheckCircle2, error: XCircle, info: Info }

export default function ToastStack({ toasts, onDismiss }) {
  return (
    <div className="toast-stack" role="status" aria-live="polite">
      {toasts.map((toast) => {
        const Icon = ICONS[toast.kind] || Info
        return (
          <div key={toast.id} className={`toast ${toast.kind}`}>
            <Icon size={16} />
            <div className="fill">
              <div className="toast-title">{toast.title}</div>
              {toast.message && <div className="toast-msg">{toast.message}</div>}
            </div>
            <button className="icon-btn sm" onClick={() => onDismiss(toast.id)} aria-label="Dismiss">
              <X size={13} />
            </button>
          </div>
        )
      })}
    </div>
  )
}
