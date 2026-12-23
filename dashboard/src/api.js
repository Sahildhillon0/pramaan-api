import { useCallback, useEffect, useState } from 'react'

const KEY = 'pramaan-key'
export const signIn = k => sessionStorage.setItem(KEY, k)
export const signOut = () => { sessionStorage.removeItem(KEY); location.reload() }

export async function call(method, path, body) {
  const r = await fetch(path, { method, headers: { Authorization: `Bearer ${sessionStorage.getItem(KEY) || ''}`, 'X-Pramaan': '1' }, body: body && JSON.stringify(body) })
  const out = await r.json().catch(() => ({ error: `status ${r.status}` }))
  if (!r.ok) throw Object.assign(Error(out.error), { status: r.status })
  return out
}

export function usePoll(path, every = 3000) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const load = useCallback(() => call('GET', path).then(d => { setData(d); setError('') }, e => setError(e.message)), [path])
  useEffect(() => {
    load()
    const t = setInterval(load, every)
    return () => clearInterval(t)
  }, [load, every])
  return { data, error, load }
}

export const short = id => (id && id.length > 14 ? id.slice(0, 11) + '...' : id || '-')
export const when = t => (t ? new Date(t).toLocaleString() : '-')
export const LEVEL = { observe: 'watch', alert: 'alert', challenge: 'ask to sign in again', rate_limit: 'slow down', block: 'block', allow: 'allow' }
export const KIND = {
  object_access: "reading others' records", credential_stuffing: 'trying leaked passwords', code_guessing: 'guessing a password or code', flow_flood: 'flooding a step',
  flow_abuse: 'breaking the order of steps', role_abuse: 'using a staff API', key_misuse: 'partner key at a new address', spread_attack: 'one attack from many addresses', heavy_use: 'far more calls than normal',
}

export function left(until, now) {
  const s = Math.max(0, Math.round((new Date(until) - now) / 1000))
  return s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min` : s >= 60 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${s} s`
}
