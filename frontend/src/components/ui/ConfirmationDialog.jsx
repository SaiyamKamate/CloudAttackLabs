import { useEffect, useRef, useState } from 'react'
import { AlertTriangle, HelpCircle } from 'lucide-react'

// A modal asking the user to confirm a sensitive operation. With `input`
// ({ label, placeholder, required }), it also asks for a short text (a reason)
// and passes it to onConfirm; Confirm stays disabled while a required text is empty.
export default function ConfirmationDialog({
  title, children, confirmLabel = 'Confirm', danger = false, input = null, onConfirm, onCancel,
}) {
  const cancelRef = useRef(null)
  const [text, setText] = useState('')
  const missing = Boolean(input?.required) && !text.trim()

  useEffect(() => {
    cancelRef.current?.focus()
    const onKey = (event) => { if (event.key === 'Escape') onCancel() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onCancel])

  return (
    <>
      <div className="backdrop dialog-backdrop" onClick={onCancel} />
      <div className="dialog" role="alertdialog" aria-modal="true" aria-labelledby="dialog-title">
        <div className="dialog-header">
          <div className={`dialog-icon${danger ? ' danger' : ''}`}>
            {danger ? <AlertTriangle size={16} /> : <HelpCircle size={16} />}
          </div>
          <h2 id="dialog-title" style={{ paddingTop: 6 }}>{title}</h2>
        </div>
        <div className="dialog-body">
          {children}
          {input && (
            <label className="stack-sm" style={{ gap: 4, marginTop: 10, display: 'flex' }}>
              <span className="small" style={{ fontWeight: 600 }}>{input.label}{input.required ? '' : ' (optional)'}</span>
              <textarea className="input" rows={2} maxLength={500} value={text} placeholder={input.placeholder ?? ''}
                onChange={(e) => setText(e.target.value)} style={{ resize: 'vertical', width: '100%' }} />
            </label>
          )}
        </div>
        <div className="dialog-footer">
          <button ref={cancelRef} className="btn" onClick={onCancel}>Cancel</button>
          <button className={`btn ${danger ? 'btn-danger-solid' : 'btn-primary'}`} disabled={missing}
            onClick={() => onConfirm(input ? text.trim() : true)}>{confirmLabel}</button>
        </div>
      </div>
    </>
  )
}
