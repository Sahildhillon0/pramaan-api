import { useEffect, useMemo, useState } from 'react'
import { KIND, LEVEL, call, left, short, usePoll, when } from './api'
import { Ask, Code, Table, Tag } from './ui'

const scopeText = s => [s.identity && `user ${short(s.identity)}`, s.source && `address ${short(s.source)}`, s.target && `account ${short(s.target)}`].filter(Boolean).join(', ') || 'every user'

export default function Enforcement({ can }) {
  const actions = usePoll('/actions', 2000), policy = usePoll('/policy', 2000)
  const [now, setNow] = useState(Date.now())
  const [ask, setAsk] = useState(null)
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t) }, [])
  const a = actions.data, p = policy.data
  if (!a || !p) return <p className="dim">{actions.error || policy.error || 'Loading...'}</p>
  const reload = () => { actions.load(); policy.load() }
  const send = (path, body) => async reason => { await call('POST', path, { ...body, reason }); reload() }
  const active = a.actions.filter(x => x.state === 'active'), past = a.actions.filter(x => x.state !== 'active')
  const current = p.versions.find(v => v.version === p.active), body = current?.body
  const live = a.overrides.filter(o => o.state === 'active')
  const row = x => <tr key={x.id}>
    <td><Tag of={x.level}>{LEVEL[x.level]}</Tag></td><td><Code tag>{scopeText(x.scope)}</Code></td>
    <td><Code>{x.scope.route || x.scope.family}</Code>{x.scope.unowned && <div className="dim">only records that are not theirs</div>}</td>
    <td>{KIND[x.reason] || x.reason}<div className="dim">risk {x.risk.toFixed(2)}{x.repeat > 0 && `, repeated ${x.repeat} time${x.repeat > 1 ? 's' : ''}`}</div></td>
    <td className="num">{a.refused[x.id] || 0}</td>
    <td className="num">{x.state === 'active' ? left(x.expires_at, now) : x.state === 'cancelled' ? `cancelled by ${x.ended_by}` : `expired ${when(x.expires_at)}`}</td>
    {x.state === 'active' && <td>{can('analyst') && <button onClick={() => setAsk({ title: 'Cancel this action', text: 'The user can continue at once. They stay exempt here until the action would have ended.', action: 'Cancel action', onDone: send(`/actions/${x.id}/cancel`) })}>Cancel</button>}</td>}
  </tr>
  return <>
    <h1>Enforcement</h1>
    <div className="problem" role="alert">{actions.error || policy.error}</div>
    <div className="tiles">
      <div className={`card ${p.kill ? 'off' : ''}`}><div className="dim">Mode</div><b>{p.kill ? 'Kill switch is on, nothing is enforced' : !body.enforce.length ? 'Watching only' : body.enforce.includes('*') ? 'Enforcing every API' : `Enforcing ${body.enforce.length} API${body.enforce.length > 1 ? 's' : ''}`}</b>
        <div className="dim">policy version {p.active}</div>
        {can('administrator') && <button className={p.kill ? 'main' : 'danger'} onClick={() => setAsk(p.kill
          ? { title: 'Turn the kill switch off', text: 'Policy, actions and overrides apply again.', action: 'Turn off', onDone: send('/policy/kill-switch', { on: false }) }
          : { title: 'Turn the kill switch on', text: 'Every API goes back to watching only. Blocks set by people stop too.', action: 'Stop all enforcement', danger: true, onDone: send('/policy/kill-switch', { on: true }) })}>{p.kill ? 'Turn kill switch off' : 'Kill switch'}</button>}</div>
      <Guards p={p} />
      <div className="card"><div className="dim">Active actions</div><b>{active.length}</b><div className="dim">{live.length} override{live.length === 1 ? '' : 's'} by people</div></div>
    </div>
    <h2>Active actions</h2>
    <Table heads={['Action', 'Who', 'API', 'Why', 'Refused', 'Time left', '']} empty="No action is active.">{active.map(row)}</Table>
    <h2>Overrides by people</h2>
    <Table heads={['Effect', 'Who', 'API', 'Reason', 'By', 'Time left', '']} empty="No override is active.">
      {live.map(o => <tr key={o.id}><td><Tag of={o.effect}>{LEVEL[o.effect]}</Tag></td><td><Code tag>{scopeText(o.scope)}</Code></td><td><Code>{o.scope.route || o.scope.family || 'every API'}</Code></td><td>{o.reason}</td><td>{o.actor}</td><td className="num">{left(o.expires, now)}</td>
        <td>{can('analyst') && <button onClick={() => setAsk({ title: 'End this override', text: 'Automatic decisions apply again.', action: 'End override', onDone: send(`/overrides/${o.id}/end`) })}>End</button>}</td></tr>)}
    </Table>
    {can('analyst') && <NewOverride setAsk={setAsk} send={send} routes={p.routes} wide={can('administrator')} />}
    <Routes key={p.active} p={p} body={body} can={can} setAsk={setAsk} send={send} />
    <Rules p={p} body={body} can={can} setAsk={setAsk} send={send} />
    <h2>Policy versions</h2>
    <Table heads={['Version', 'Changed', 'By', 'Reason', 'APIs enforced', '']}>
      {p.versions.map(v => <tr key={v.version}><td className="num">{v.version}{v.version === p.active && <b> active</b>}</td><td className="num">{when(v.at)}</td><td>{v.actor}</td><td>{v.reason}</td><td className="num">{v.body.enforce.includes('*') ? 'all' : v.body.enforce.length}{v.body.strict.length > 0 && `, ${v.body.strict.length} strict`}</td>
        <td>{v.version === p.active && v.parent != null && can('administrator') && <button onClick={() => setAsk({ title: `Go back to version ${v.parent}`, text: `Version ${v.parent} becomes active and every automatic action made under version ${v.version} ends. Overrides by people stay.`, action: 'Roll back', onDone: send('/policy/rollback') })}>Roll back to {v.parent}</button>}</td></tr>)}
    </Table>
    {past.length > 0 && <details className="card"><summary>Past actions ({past.length})</summary><Table heads={['Action', 'Who', 'API', 'Why', 'Refused', 'Ended']}>{past.map(row)}</Table></details>}
    {can('analyst') && <Audit />}
    {ask && <Ask {...ask} onClose={() => setAsk(null)} />}
  </>
}

function Guards({ p }) {
  const down = p.guards === null, none = !down && !p.guards.length
  const slow = !down && p.guards.some(g => g.seq !== p.seq)
  return <div className={`card ${down || none || p.guards?.some(g => g.lost || g.problem) ? 'off' : ''}`}><div className="dim">Guards</div>
    <b>{down ? 'Shared store not reachable' : none ? 'No guard is running' : `${p.guards.length} running${slow ? ', updating' : ''}`}</b>
    {down && <div className="dim">Guards keep their last policy. Changes are saved and sent when the store is back.</div>}
    {!down && p.guards.map(g => <div className="dim" key={g.name}>{g.name}: model {g.model}, {g.written} decisions logged{g.lost > 0 && `, ${g.lost} LOST`}{g.problem && `, ${g.problem}`}</div>)}
  </div>
}

function NewOverride({ setAsk, send, routes, wide }) {
  const [f, setF] = useState({ effect: 'allow', who: 'identity', value: '', route: '', hours: 1 })
  const set = k => e => setF({ ...f, [k]: e.target.value })
  const scope = { ...(f.who !== 'all' && { [f.who]: f.value.trim() }), ...(f.route && { route: f.route }) }
  const ready = (f.who === 'all' ? f.route : f.value.trim()) && Number(f.hours) > 0
  return <details className="card"><summary>Add an override</summary><div className="bar">
    <label>Effect<select value={f.effect} onChange={set('effect')}><option value="allow">allow</option><option value="rate_limit">slow down</option><option value="block">block</option></select></label>
    <label>Who<select value={f.who} onChange={set('who')}><option value="identity">one user</option><option value="source">one address</option>{wide && <option value="all">every user</option>}</select></label>
    {f.who !== 'all' && <label>Pseudonym<input value={f.value} placeholder="k1..." onChange={set('value')} /></label>}
    <label>API<select value={f.route} onChange={set('route')}><option value="">{f.who === 'all' ? 'choose one' : 'every API'}</option>{routes.map(r => <option key={r.route}>{r.route}</option>)}</select></label>
    <label>Hours<input type="number" min="1" max={wide ? 720 : 24} value={f.hours} onChange={set('hours')} /></label>
    <button className="main" disabled={!ready} onClick={() => setAsk({ title: 'Add an override', text: `${LEVEL[f.effect]}: ${scopeText(scope)}, ${f.route || 'every API'}, for ${f.hours} h.`, action: 'Add', onDone: send('/overrides', { effect: f.effect, scope, seconds: Math.round(f.hours * 3600) }) })}>Add</button>
  </div></details>
}

function Routes({ p, body, can, setAsk, send }) {
  const names = useMemo(() => p.routes.map(r => r.route), [p.routes])
  const all = body.enforce.includes('*')
  const saved = r => (body.strict.includes(r) ? 'strict' : all || body.enforce.includes(r) ? 'enforce' : 'watch')
  const [draft, setDraft] = useState({})
  const [every, setEvery] = useState(false)
  const mode = r => draft[r] ?? (every ? (saved(r) === 'strict' ? 'strict' : 'enforce') : saved(r))
  const changed = every !== false || Object.keys(draft).some(r => draft[r] !== saved(r))
  const known = [...new Set([...names, ...body.enforce.filter(r => r !== '*'), ...body.strict])]
  const next = () => {
    const strict = known.filter(r => mode(r) === 'strict')
    const whole = (every || all) && known.every(r => mode(r) !== 'watch')
    return { enforce: whole ? ['*'] : known.filter(r => mode(r) !== 'watch'), strict }
  }
  return <>
    <h2>APIs</h2>
    <p className="dim">Check what each API would have done before you enforce it. Strict refuses the first request for a record that belongs to someone else, and a partner key used from a new address.</p>
    {p.no_owner_data?.length > 0 && <p className="dim">For {p.no_owner_data.length} APIs, normal traffic does not show who owns the records. The guard can only stop someone there when the answers show other people's data. If their records are private, add them to private_routes in the estate file and train again: {p.no_owner_data.map(r => <span key={r}><Code>{r}</Code> </span>)}</p>}
    <Table heads={['API', 'Requests', 'Would slow or challenge', 'Would block', 'People affected', 'Refused', 'Mode']} empty="No traffic yet.">
      {p.routes.map(r => <tr key={r.route}><td><Code>{r.route}</Code> <span className={r.label}>{r.label}</span></td><td className="num">{r.requests}</td><td className="num">{r.challenge + r.rate_limit}</td><td className="num">{r.block}</td><td className="num">{r.people}</td><td className="num">{r.refused}</td>
        <td>{can('administrator') ? <select aria-label={`Mode for ${r.route}`} value={mode(r.route)} onChange={e => setDraft({ ...draft, [r.route]: e.target.value })}><option value="watch">watch</option><option value="enforce">enforce</option><option value="strict">strict</option></select> : mode(r.route)}</td></tr>)}
    </Table>
    {can('administrator') && <div className="bar">
      <button className="main" disabled={!changed} onClick={() => { const n = next(); setAsk({ title: 'Change the policy', text: `${n.enforce[0] === '*' ? 'Every API' : `${n.enforce.length} APIs`} will be enforced, ${n.strict.length} of them strictly. This becomes a new version you can roll back.`, action: 'Apply', onDone: send('/policy', n) }) }}>Apply changes</button>
      {!all && <button onClick={() => { setEvery(true); setDraft({}) }}>Set every API to enforce</button>}
      {changed && <button onClick={() => { setEvery(false); setDraft({}) }}>Discard</button>}
      {p.models.length > 1 && <label>Model<select value={body.model} onChange={e => { const model = e.target.value; setAsk({ title: 'Change the model', text: `Guards load model ${model} without a restart.`, action: 'Use this model', onDone: send('/policy', { model }) }) }}>{!p.models.includes(body.model) && <option value={body.model}>{body.model || 'as started'}</option>}{p.models.map(m => <option key={m}>{m}</option>)}</select></label>}
    </div>}
  </>
}

function Rules({ p, body, can, setAsk, send }) {
  if (!p.rules.length) return null
  const flip = (list, r) => (list.includes(r) ? list.filter(x => x !== r) : [...list, r])
  return <>
    <h2>Learned rules</h2>
    <p className="dim">These were learned from normal traffic. A rule only raises alerts until a person approves it.</p>
    <Table heads={['Step', 'Rule', 'Learned from', 'Strongest action', '']}>
      {p.rules.map(r => {
        const on = body.approved_rules.includes(r.route)
        return <tr key={r.route}><td><Code>{r.route}</Code></td><td>{[r.once && 'once for each record', r.after.length > 0 && `only after ${r.after.join(' and ')}`].filter(Boolean).join(', ')}</td><td>{r.objects} records, {r.people} people</td>
          <td>{on ? 'block' : 'alert'}{body.not_releases.includes(r.route) && <div className="dim">never treated as a release</div>}</td>
          <td>{can('administrator') && <button onClick={() => setAsk({ title: on ? 'Withdraw the approval' : 'Approve this rule', text: on ? 'Breaking this rule only raises an alert again.' : 'Breaking this rule can then lead to a challenge, a slow down or a block, on APIs that are enforced.', action: on ? 'Withdraw' : 'Approve', onDone: send('/policy', { approved_rules: flip(body.approved_rules, r.route) }) })}>{on ? 'Withdraw' : 'Approve'}</button>}</td></tr>
      })}
    </Table>
  </>
}

function Audit() {
  const { data } = usePoll('/audit', 5000)
  return <details className="card"><summary>Audit log</summary><Table heads={['Time', 'Who', 'What', 'Target', 'Reason']} empty="No changes yet.">
    {data?.audit.map(x => <tr key={x.id}><td className="num">{when(x.at)}</td><td>{x.actor}<div className="dim">{x.role}</div></td><td>{x.what}</td><td><Code>{x.target}</Code></td><td>{x.reason}</td></tr>)}
  </Table></details>
}
