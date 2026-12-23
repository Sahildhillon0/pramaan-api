import { useState } from 'react'
import { LEVEL, call, short, usePoll, when } from './api'
import { Ask, Code, Dialog, Table, Tag } from './ui'

function save(data) {
  const link = Object.assign(document.createElement('a'), { href: URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })), download: 'pramaan-findings.json' })
  link.click()
  URL.revokeObjectURL(link.href)
}

const STATUS = { open: 'open', confirmed: 'real attack', dismissed: 'false alarm', allowed: 'allowed access' }

export default function Findings({ can }) {
  const { data, error, load } = usePoll('/findings', 4000)
  const [only, setOnly] = useState('open')
  const [id, setId] = useState(null)
  if (!data) return <p className="dim">{error || 'Loading...'}</p>
  const shown = data.findings.filter(f => !only || f.status === only)
  const open = data.findings.find(f => f.id === id)
  return <>
    <h1>Findings</h1>
    <div className="dim">{data.findings.length} findings from {data.decisions} requests</div>
    <div className="problem" role="alert">{error}</div>
    {data.incidents.length > 0 && <><h2>Attacks with several steps</h2>
      {data.incidents.map(i => <details className="card" key={i.id} open={data.incidents.length < 4}>
        <summary><Tag of={i.level}>{LEVEL[i.level]}</Tag> {i.title}, risk {i.risk.toFixed(2)}</summary>
        <ol>{i.steps.map((s, n) => <li key={n}>{s.time && <span className="num dim">{when(s.time)}{'  '}</span>}{s.title}: <Code>{s.route}</Code>{s.label && <span className={s.label}> {s.label}</span>}{s.requests && <span className="dim">, {s.requests} request{s.requests > 1 ? 's' : ''}</span>}</li>)}</ol>
        <div className="dim">{i.owasp.join(', ')}</div>
      </details>)}<h2>All findings</h2></>}
    <div className="bar">
      <button aria-pressed={!only} onClick={() => setOnly('')}>All {data.findings.length}</button>
      {Object.entries(STATUS).map(([k, name]) => <button key={k} aria-pressed={only === k} onClick={() => setOnly(k)}>{name} {data.findings.filter(f => f.status === k).length}</button>)}
      <button className="right" onClick={() => save({ findings: shown, incidents: data.incidents })}>Export as JSON</button>
    </div>
    <Table heads={['Priority', 'Level', 'What happened', 'User', 'API', 'Status']} empty="Nothing here.">
      {shown.map(f => <tr key={f.id}>
        <td className="num">{f.priority.toFixed(2)}</td><td><Tag of={f.level}>{LEVEL[f.level]}</Tag></td>
        <td><button className="link" onClick={() => setId(f.id)}>{f.title}</button><div className="dim">{f.summary}</div></td>
        <td><Code tag>{short(f.identity || f.source)}</Code><div className="dim">{f.identity ? f.role : f.kind === 'possible_release' ? 'many users' : f.kind === 'spread_attack' ? 'many addresses' : 'not signed in'}</div></td>
        <td>{f.routes.map(r => <div key={r.route}><Code>{r.route}</Code> <span className={r.label}>{r.label}</span></div>)}</td><td>{STATUS[f.status]}</td>
      </tr>)}
    </Table>
    {open && <Detail key={open.id} f={open} can={can} load={load} onClose={() => setId(null)} />}
  </>
}

function Detail({ f, can, load, onClose }) {
  const [comment, setComment] = useState(f.comment)
  const [problem, setProblem] = useState('')
  const [ask, setAsk] = useState(false)
  const [not, setNot] = useState(false)
  const review = status => call('PATCH', '/findings/' + f.id, { status, comment }).then(() => { load(); onClose() }, e => setProblem(e.message))
  return <Dialog title={f.title} onClose={onClose}>
    <p>{f.summary} {f.before_block == null ? 'It never reached the block level.' : `${f.before_block} requests succeeded before it reached the block level.`}</p>
    <p className="dim">{f.owasp}. Highest risk {f.risk.toFixed(2)}, model {f.model}, {f.identity ? 'user' : 'source'} <Code>{f.identity || f.source}</Code>{f.kind === 'key_misuse' && <>, address <Code>{f.source}</Code></>}</p>
    <h2>Why it was flagged</h2><ul>{f.signals.map(s => <li key={s.name}>{s.text} (weight {s.weight}, strength {s.strength.toFixed(2)})</li>)}</ul>
    {f.learning && <p className="dim">Part of this is on an API with little history, where the strongest action is an alert.</p>}
    <h2>Priority</h2><ul><li>risk {f.risk.toFixed(2)}</li><li>sensitive data {f.impact.data.toFixed(2)}</li><li>public exposure {f.impact.exposure.toFixed(2)}</li><li>number of records {f.impact.spread.toFixed(2)}</li></ul>
    <h2>Timeline</h2>
    <Table heads={['Time', 'API', 'Record', 'Risk', 'Level', 'Status']}>
      {f.timeline.map((t, i) => <tr key={i}><td className="num">{when(t.time)}</td><td><Code>{t.route}</Code></td><td><Code tag>{short(t.object)}</Code></td><td className="num">{t.risk.toFixed(2)}</td><td><Tag of={t.action}>{LEVEL[t.action]}</Tag></td><td className="num">{t.status}</td></tr>)}
    </Table>
    {f.requests > f.timeline.length && <p className="dim">Showing the first {f.timeline.length} of {f.requests} requests.</p>}
    {can('analyst') && <><h2>Your review</h2>
      <textarea rows={2} maxLength={300} value={comment} placeholder="Comment" aria-label="Comment" onChange={e => setComment(e.target.value)} />
      <div className="bar">
        <button onClick={() => review('confirmed')}>Real attack</button><button onClick={() => review('dismissed')}>False alarm</button>
        {['object_access', 'key_misuse'].includes(f.kind) && <button onClick={() => review('allowed')}>{f.kind === 'key_misuse' ? 'Allow this address' : 'Allow this access'}</button>}
        {f.kind === 'possible_release' && can('administrator') && <button onClick={() => setNot(true)}>Not a release</button>}
        {f.status !== 'open' && <button onClick={() => review('open')}>Reopen</button>}
        {f.identity && f.routes.length > 0 && <button onClick={() => setAsk(true)}>Exempt this user for 24 hours</button>}
      </div>
      <div className="problem" role="alert">{problem}</div>
      <div className="dim">A review trains the next model. An exemption takes effect within a second.</div></>}
    {not && <Ask title="This is not a release" text={`Changes on ${f.routes.map(r => r.route).join(', ')} will be judged user by user, even when many users change together.`} action="Confirm" onClose={() => setNot(false)}
      onDone={async reason => { const p = await call('GET', '/policy'); const now = p.versions.find(v => v.version === p.active).body.not_releases; await call('POST', '/policy', { not_releases: [...new Set([...now, ...f.routes.map(r => r.route)])], reason }) }} />}
    {ask && <Ask title="Exempt this user" text={`They will not be challenged, slowed or blocked on ${f.routes.map(r => r.route).join(', ')} for 24 hours. Findings continue.`} action="Exempt" onClose={() => setAsk(false)}
      onDone={async reason => { for (const r of f.routes) await call('POST', '/overrides', { effect: 'allow', scope: { identity: f.identity, route: r.route }, seconds: 86400, reason }) }} />}
  </Dialog>
}
