import { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import '../../discovery/style.css'
import './extra.css'
import { call, signIn, signOut } from './api'
import Enforcement from './Enforcement'
import Evaluation from './Evaluation'
import Findings from './Findings'
import Graph from './Graph'
import Inventory from './Inventory'

const PAGES = { inventory: ['Inventory', Inventory], graph: ['Graph', Graph], findings: ['Findings', Findings], enforcement: ['Enforcement', Enforcement], evaluation: ['Evaluation', Evaluation] }
const ROLES = ['viewer', 'analyst', 'administrator']
const page = () => (PAGES[location.hash.slice(2)] ? location.hash.slice(2) : 'inventory')

function App() {
  const [me, setMe] = useState(undefined)
  const [at, setAt] = useState(page())
  const enter = () => call('GET', '/me').then(setMe, () => setMe(null))
  useEffect(() => {
    enter()
    const move = () => setAt(page())
    addEventListener('hashchange', move)
    return () => removeEventListener('hashchange', move)
  }, [])
  if (me === undefined) return <main className="dim">Loading...</main>
  if (!me) return <SignIn onDone={enter} />
  const Page = PAGES[at][1]
  const can = role => ROLES.indexOf(me.role) >= ROLES.indexOf(role)
  return <main>
    <nav>{Object.entries(PAGES).map(([k, [name]]) => <a key={k} href={`#/${k}`} aria-current={k === at ? 'page' : undefined}>{name}</a>)}
      <span className="dim right">{me.name}, {me.role} <button className="link" onClick={signOut}>Sign out</button></span></nav>
    <Page can={can} />
  </main>
}

function SignIn({ onDone }) {
  const [key, setKey] = useState('')
  const [error, setError] = useState('')
  const send = async e => {
    e.preventDefault()
    signIn(key.trim())
    try { await call('GET', '/me'); onDone() } catch (x) { setError(x.message) }
  }
  return <main className="narrow"><h1>PramaanAPI</h1><p className="dim">Your access key is in <code>.lab/access-keys.json</code>.</p>
    <form className="bar" onSubmit={send}><input type="password" autoComplete="off" autoFocus aria-label="Access key" placeholder="Access key" value={key} onChange={e => setKey(e.target.value)} /><button className="main">Sign in</button></form>
    <div className="problem" role="alert">{error}</div></main>
}

createRoot(document.getElementById('root')).render(<App />)
