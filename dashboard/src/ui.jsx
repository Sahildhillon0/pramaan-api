import { useEffect, useRef, useState } from 'react'

export const Tag = ({ of, children }) => <span className={`tag ${of}`}>{children ?? of}</span>
export const Code = ({ children, tag }) => <code className={tag ? 'tag' : undefined}>{children}</code>

export function Table({ heads, children, empty }) {
  const none = !children || (Array.isArray(children) && !children.length)
  return <div className="scroll"><table>
    <thead><tr>{heads.map(h => <th key={h}>{h}</th>)}</tr></thead>
    <tbody>{none ? <tr><td colSpan={heads.length} className="dim">{empty}</td></tr> : children}</tbody>
  </table></div>
}

export function Dialog({ title, onClose, children }) {
  const ref = useRef()
  useEffect(() => { ref.current.showModal() }, [])
  return <dialog ref={ref} onClose={onClose} aria-label={typeof title === 'string' ? title : undefined}>
    <div className="row"><h1>{title}</h1><button onClick={() => ref.current.close()}>Close</button></div>
    {children}
  </dialog>
}

export function Ask({ title, text, action, danger, onDone, onClose }) {
  const [reason, setReason] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const send = async e => {
    e.preventDefault()
    setBusy(true)
    try { await onDone(reason.trim()); onClose() } catch (x) { setError(x.message); setBusy(false) }
  }
  return <Dialog title={title} onClose={onClose}>
    <p>{text}</p>
    <form onSubmit={send}>
      <label>Reason, kept in the audit log<textarea rows={2} maxLength={300} required value={reason} onChange={e => setReason(e.target.value)} /></label>
      <div className="bar"><button disabled={busy || !reason.trim()} className={danger ? 'danger' : 'main'}>{action}</button></div>
      <div className="problem" role="alert">{error}</div>
    </form>
  </Dialog>
}
