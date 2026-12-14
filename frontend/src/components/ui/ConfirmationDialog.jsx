import { useEffect, useRef, useState } from 'react'
import { AlertTriangle } from 'lucide-react'
import { Field } from './Layout.jsx'

// A modal asking the user to confirm a sensitive operation. With `input`
// ({ label, placeholder, required }), it also asks for a short text (a reason)
// and passes it to onConfirm; Confirm stays disabled while a required text is empty.
export default function ConfirmationDialog({
  title, children, confirmLabel = 'Confirm', danger = false, input = null, onConfirm, onCancel,
}) {
  const dialogRef = useRef(null)
  const cancelRef = useRef(null)
  const [text, setText] = useState('')
  const missing = Boolean(input?.required) && !text.trim()

  useEffect(() => {
    const before = document.activeElement
    cancelRef.current?.focus()
    return () => before?.focus?.()
  }, [])

  useEffect(() => {
    const onKey = (event) => {
      if (event.key === 'Escape') onCancel()
      if (event.key !== 'Tab') return
      // Keep the focus inside the dialog.
      const stops = [...dialogRef.current.querySelectorAll('button:not(:disabled), textarea')]
      const edge = event.shiftKey ? stops[0] : stops[stops.length - 1]
      if (document.activeElement === edge || !dialogRef.current.contains(document.activeElement)) {
        event.preventDefault()
        ;(event.shiftKey ? stops[stops.length - 1] : stops[0]).focus()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onCancel])

  return (
    <>
      <div className="backdrop dialog-backdrop" onClick={onCancel} />
      <div className="dialog" role="alertdialog" aria-modal="true" aria-labelledby="dialog-title" ref={dialogRef}>
        <div className="dialog-header">
          {danger && <AlertTriangle size={18} />}
          <h2 id="dialog-title">{title}</h2>
        </div>
        <div className="dialog-body">
          <div>{children}</div>
          {input && (
            <Field label={`${input.label}${input.required ? '' : ' (optional)'}`}>
              <textarea className="input" rows={2} maxLength={500} value={text} placeholder={input.placeholder ?? ''}
                onChange={(e) => setText(e.target.value)} />
            </Field>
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
