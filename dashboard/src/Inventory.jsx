import { useState } from 'react'
import { call, usePoll } from './api'
import { Code, Dialog, Table, Tag } from './ui'

export default function Inventory({ can }) {
  const { data, error, load } = usePoll('/inventory', 15000)
  const [only, setOnly] = useState('')
  const [text, setText] = useState('')
  const [open, setOpen] = useState(null)
  const [problem, setProblem] = useState('')
  if (!data) return <p className="dim">{error || 'Loading...'}</p>
  const counts = Object.groupBy(data.apis, a => a.label)
  const shown = data.apis.filter(a => (!only || a.label === only) && [a.id, a.path, a.owner, ...a.sensitive_types].join(' ').toLowerCase().includes(text.toLowerCase()))
  const show = id => call('GET', '/inventory/' + encodeURIComponent(id)).then(setOpen, e => setProblem(e.message))
  const decide = async (step, evidence_id, api) => {
    try { await call('POST', '/inventory/merges' + step, { evidence_id, api, reason: 'dashboard' }); setOpen(null); setProblem(''); load() } catch (e) { setProblem(e.message) }
  }
  return <>
    <h1>API inventory</h1>
    <div className="dim">{data.estate}: {data.apis.length} APIs, highest risk first</div>
    <div className="problem" role="alert">{problem || error}</div>
    <div className="bar">
      <button aria-pressed={!only} onClick={() => setOnly('')}>All {data.apis.length}</button>
      {Object.entries(counts).map(([k, v]) => <button key={k} aria-pressed={only === k} onClick={() => setOnly(k)}>{k} {v.length}</button>)}
      <input type="search" placeholder="Search path, owner or data type" aria-label="Search" value={text} onChange={e => setText(e.target.value)} />
    </div>
    <Table heads={['Risk', 'Label', 'API', 'Personal data', 'Sign-in seen', 'Owner', 'Requests']} empty="Nothing matches.">
      {shown.map(a => <tr key={a.id}>
        <td className="num">{a.risk.toFixed(2)}</td><td><Tag of={a.label} /></td>
        <td><button className="link" onClick={() => show(a.id)}><Code>{a.method} {a.path}</Code></button>{a.findings.length > 0 && <div className="dim">{a.findings.join('; ')}</div>}</td>
        <td>{a.sensitive_types.join(', ') || '-'}</td><td>{a.auth.observed.join(', ') || '-'}</td><td>{a.owner}</td><td className="num">{a.traffic?.requests ?? 0}</td>
      </tr>)}
    </Table>
    {data.suggestions.length > 0 && <><h2>Possible duplicates</h2><div className="dim">These look alike, but not enough to merge automatically.</div>
      {data.suggestions.map(s => <div className="row bar" key={s.evidence_id + s.api}><span><Code>{s.evidence}</Code> ({s.source}) may be <Code>{s.api}</Code>, score {s.score}</span>{can('analyst') && <button onClick={() => decide('', s.evidence_id, s.api)}>Merge</button>}</div>)}</>}
    {data.decisions.length > 0 && <><h2>Your corrections</h2>
      {data.decisions.map(d => <div className="row bar" key={d.evidence_id + d.api}><span>{d.kind === 'apart' ? 'Kept apart from' : 'Merged into'} <Code>{d.api}</Code></span>{can('analyst') && <button onClick={() => decide('/forget', d.evidence_id, d.api)}>Remove correction</button>}</div>)}</>}
    {data.gaps.length > 0 && <><h2>Not covered by the code scan</h2><ul>{data.gaps.map(g => <li key={g}>{g}</li>)}</ul></>}
    {data.unmatched.length > 0 && <><h2>Requests that matched nothing</h2><ul>{data.unmatched.map(u => <li key={u.method + u.path}>{u.method} {u.path}: {u.requests} requests, never answered</li>)}</ul></>}
    {open && <Dialog title={<Code>{open.method} {open.path}</Code>} onClose={() => setOpen(null)}>
      <p><Tag of={open.label} />, confidence {Math.round(open.confidence * 100)}%, owner {open.owner}, {open.exposure}</p>
      <h2>Why this label</h2><ul>{open.reasons.map(r => <li key={r}>{r}</li>)}</ul>
      {open.findings.length > 0 && <><h2>Problems</h2><ul>{open.findings.map(r => <li key={r}>{r}</li>)}</ul></>}
      {open.owasp?.length > 0 && <p className="dim">{open.owasp.join(', ')}</p>}
      {open.sensitive.length > 0 && <><h2>Personal data seen</h2><ul>{open.sensitive.map(s => <li key={s.type + s.where}>{s.type} in {s.where} ({s.matches} of {s.values} values)</li>)}</ul></>}
      <h2>Evidence</h2>
      {open.evidence.map((e, i) => <div className="row bar" key={e.id}><span>{e.source}: <Code>{e.path}</Code><div className="dim">{e.location}, match {e.score}</div></span>{i > 0 && can('analyst') && <button onClick={() => decide('/undo', e.id, open.id)}>Not the same API</button>}</div>)}
      <h2>History</h2><ul>{open.history.map((h, i) => <li key={i}>{new Date(h.at).toLocaleString()}: {h.change}</li>)}</ul>
    </Dialog>}
  </>
}
