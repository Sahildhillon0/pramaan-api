import { usePoll } from './api'
import { Code, Table } from './ui'

const SETS = { dev: 'Development', reserved: 'Reserved, after one fix', blind: 'First unseen set, after two fixes', keys: 'Stolen partner keys', owners: 'Guessed IDs, API without history', limits: 'Known limits' }
const share = (a, b) => `${a} of ${b}`

export default function Evaluation() {
  const { data, error } = usePoll('/evaluation', 60000)
  if (!data) return <p className="dim">{error || 'Loading...'}</p>
  const { latest, first, akto } = data
  const row = (name, s) => <tr key={name}><td>{name}</td><td className="num">{share(s.detected, s.attacks)}</td><td className="num">{share(s.normal_disrupted, s.normal_requests)}</td>
    <td className="num">{s.records_read.watch}</td><td className="num">{s.records_read.enforce}</td><td className="num">{s.records_read.strict}</td></tr>
  const heads = ['Attack set', 'Detected', 'Normal requests disrupted', 'Records read, watching', 'Enforcing', 'Strict']
  return <>
    <h1>Evaluation</h1>
    <p className="dim">Measured on {latest.date} on {latest.machine}. All traffic is synthetic.</p>
    <h2>First scores</h2>
    <p>Each set was scored once with a detector that was already committed. These numbers are never updated.</p>
    <Table heads={heads}>{first.sets.map(s => row(`${s.name} (${s.detector_commit})`, s))}</Table>
    <ul className="dim">{first.sets.map(s => <li key={s.name}>{s.name}: {s.conditions}</li>)}</ul>
    <h2>Latest scores</h2>
    <Table heads={heads}>{Object.entries(SETS).map(([k, name]) => row(name, latest.scores[k]))}</Table>
    <h2>Unseen attacks, one by one, first score</h2>
    <Table heads={['Attack', 'Detected', 'Seconds to alert', 'Read, watching', 'Enforcing', 'Strict']}>
      {Object.entries(first.sets.find(s => s.name === 'unseen').by_attack).map(([n, a]) => <tr key={n}><td>{n.replaceAll('_', ' ')}</td><td className={a.detected ? undefined : 'zombie'}>{a.detected ? 'yes' : 'missed'}</td>
        <td className="num">{a.seconds_to_alert ?? '-'}</td>{['watch', 'enforce', 'strict'].map(m => <td className="num" key={m}>{a.records_read[m]}</td>)}</tr>)}</Table>
    <h2>Time added to each request</h2>
    <Table heads={['Requests a second', 'Path', 'p50 ms', 'p95 ms', 'p99 ms', 'Failed']}>
      {latest.latency.flatMap(r => [['envoy_alone', 'Envoy alone'], ['with_guard', 'With the guard']].map(([k, name]) => <tr key={r.rate + k}><td className="num">{r.rate}</td><td>{name}</td>
        {['p50_ms', 'p95_ms', 'p99_ms'].map(p => <td className="num" key={p}>{r[k][p].toFixed(2)}</td>)}<td className="num">{r[k].failed}</td></tr>))}</Table>
    <h2>Several guards</h2>
    <Table heads={['Setup', 'Detected', 'Records read', 'Normal requests refused']}>{Object.entries(latest.guards).map(([k, g]) => <tr key={k}><td>{k}</td><td className="num">{share(g.detected, g.attacks)}</td><td className="num">{g.records_read}</td><td className="num">{g.normal_refused}</td></tr>)}</Table>
    <h2>If the guard is killed</h2>
    <p>Traffic continues. At {latest.crash.rate} requests a second, {latest.crash.runs.map(r => r.lost).join(', ')} decisions were lost in {latest.crash.runs.length} tries.</p>
    <h2>Compared with Akto</h2>
    <p>Both read the same {akto.requests} requests. From traffic alone, Akto {akto.version} found {share(akto.akto.right, akto.in_traffic)} APIs and PramaanAPI {share(akto.ours.right, akto.in_traffic)}. Akto raised {akto.abuse_findings} abuse findings from the import, which does not run its own attack detection.</p>
    <p className="dim">Settings: <Code>{akto.settings}</Code></p>
    <p>Not compared:</p><ul>{akto.not_compared.map(x => <li key={x}>{x}</li>)}</ul>
  </>
}
