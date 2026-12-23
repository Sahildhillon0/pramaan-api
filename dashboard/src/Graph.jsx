import { useEffect, useRef } from 'react'
import { graphView } from '../../discovery/graph.js'
import { usePoll } from './api'

export default function Graph() {
  const { data, error } = usePoll('/graph', 30000)
  const holder = useRef(), show = useRef()
  useEffect(() => { show.current = graphView(holder.current) }, [])
  useEffect(() => { if (data) show.current(data) }, [data])
  return <><h1>Dependency graph</h1><div className="problem" role="alert">{error}</div><div ref={holder} /></>
}
