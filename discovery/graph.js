const SVG = 'http://www.w3.org/2000/svg'
const COLUMNS = [['caller', 'Who calls', 10, 160], ['api', 'APIs', 270, 400], ['service', 'Services', 780, 160], ['outside', 'Outside', 1020, 160]]
const ROW = 26
const TOP = 34
const WIDE = 1190
const BACK = { calls: 'called by', 'served by': 'serves', 'gives IDs to': 'gets IDs from' }

const el = (tag, props = {}, ...kids) => { const n = Object.assign(document.createElement(tag), props); n.append(...kids.filter(k => k != null)); return n }
const svg = (tag, attrs = {}, ...kids) => { const n = document.createElementNS(SVG, tag); Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, v)); n.append(...kids); return n }
const cut = (s, n) => (s.length > n ? s.slice(0, n - 1) + '…' : s)
const name = n => (n.kind === 'api' ? `${n.method} ${n.path}` : n.name)

function place(nodes, edges) {
  const at = new Map(), home = new Map(edges.filter(e => e.kind === 'served by').map(e => [e.from, e.to]))
  const apis = nodes.filter(n => n.kind === 'api').sort((a, b) => (home.get(a.id) || '~').localeCompare(home.get(b.id) || '~') || b.risk - a.risk || a.name.localeCompare(b.name))
  apis.forEach((n, i) => at.set(n.id, TOP + i * ROW))
  for (const kind of ['service', 'caller', 'outside']) {
    const wanted = nodes.filter(n => n.kind === kind).map(n => {
      const near = edges.flatMap(e => (e.from === n.id ? [at.get(e.to)] : e.to === n.id ? [at.get(e.from)] : [])).filter(y => y !== undefined)
      return [n, near.length ? near.reduce((a, b) => a + b) / near.length : TOP]
    }).sort((a, b) => a[1] - b[1])
    let free = TOP
    for (const [n, y] of wanted) { at.set(n.id, Math.max(free, y)); free = at.get(n.id) + ROW + 8 }
  }
  return at
}

export function graphView(holder) {
  let graph = { nodes: [], edges: [] }, only = '', picked = ''
  const bar = el('div', { className: 'bar' }), canvas = el('div', { className: 'scroll' }), about = el('div', { className: 'card' })
  about.setAttribute('aria-live', 'polite')
  holder.replaceChildren(bar, about, canvas)

  function visible() {
    if (!only) return graph
    const keep = new Set(graph.nodes.filter(n => n.kind === 'api' && (only === 'risky' ? ['shadow', 'zombie'].includes(n.label) : graph.edges.some(e => e.from === n.id && e.to === only))).map(n => n.id))
    const edges = graph.edges.filter(e => keep.has(e.from) || keep.has(e.to))
    const near = new Set([...keep, ...edges.flatMap(e => [e.from, e.to])])
    return { nodes: graph.nodes.filter(n => near.has(n.id)), edges: graph.edges.filter(e => near.has(e.from) && near.has(e.to)) }
  }

  function draw() {
    const { nodes, edges } = visible(), at = place(nodes, edges), kinds = new Map(nodes.map(n => [n.id, n.kind]))
    if (!at.has(picked)) picked = ''
    const box = Object.fromEntries(COLUMNS.map(([k, , x, w]) => [k, [x, w]]))
    const height = Math.max(TOP, ...at.values()) + ROW + 10
    const joined = new Set([picked, ...edges.filter(e => e.from === picked || e.to === picked).flatMap(e => [e.from, e.to])])
    const root = svg('svg', { viewBox: `0 0 ${WIDE} ${height}`, width: WIDE, height, class: picked ? 'graph picked' : 'graph', role: 'group', 'aria-label': 'Dependency graph' })
    COLUMNS.forEach(([, title, x]) => root.append(svg('text', { x, y: 18, class: 'head' }, title)))
    for (const e of edges) {
      const [ax, aw] = box[kinds.get(e.from)], [bx] = box[kinds.get(e.to)], y1 = at.get(e.from) + 11, y2 = at.get(e.to) + 11
      const left = e.kind === 'gives IDs to', same = kinds.get(e.from) === kinds.get(e.to)
      const [x1, x2] = left ? [ax, bx] : [ax + aw, same ? bx + aw : bx]
      const [c1, c2] = same ? [x1 + (left ? -60 : 60), x2 + (left ? -60 : 60)] : [(x1 + x2) / 2, (x1 + x2) / 2]
      root.append(svg('path', { d: `M${x1} ${y1}C${c1} ${y1} ${c2} ${y2} ${x2} ${y2}`, class: `edge${left ? ' data' : ''}${picked && (e.from === picked || e.to === picked) ? ' on' : ''}` }))
    }
    for (const n of nodes) {
      const [x, w] = box[n.kind], y = at.get(n.id)
      const g = svg('g', { class: `node ${n.label || n.kind}${joined.has(n.id) ? ' on' : ''}`, tabindex: 0, role: 'button', 'aria-pressed': n.id === picked, 'aria-label': `${n.label || n.kind} ${name(n)}` },
        svg('title', {}, name(n)), svg('rect', { x, y, width: w, height: 22, rx: 5 }))
      if (n.kind === 'api') g.append(svg('text', { x: x + 8, y: y + 15, class: 'label' }, n.label), svg('text', { x: x + 92, y: y + 15 }, cut(name(n), 46)))
      else g.append(svg('text', { x: x + 8, y: y + 15 }, cut(name(n), 24)))
      const pick = () => { picked = picked === n.id ? '' : n.id; draw(); canvas.querySelector('[aria-pressed=true]')?.focus({ preventScroll: true }) }
      g.addEventListener('click', pick)
      g.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick() } })
      root.append(g)
    }
    canvas.replaceChildren(root)
    explain()
    const services = graph.nodes.filter(n => n.kind === 'service' && graph.edges.some(e => e.to === n.id && e.kind === 'served by'))
    const chip = (k, text) => el('button', { ariaPressed: String(only === k), onclick: () => { only = k; draw() } }, text)
    bar.replaceChildren(chip('', 'Everything'), chip('risky', 'Shadow and zombie only'), ...services.map(s => chip(s.id, s.name)))
  }

  function explain() {
    const n = graph.nodes.find(n => n.id === picked), by = new Map(graph.nodes.map(n => [n.id, n]))
    if (!n) return about.replaceChildren(el('span', { className: 'dim' }, 'Pick a box to see what it is connected to. Dashed lines mean IDs from one API are used in another.'))
    const facts = n.kind === 'api' ? [`${n.label}, risk ${n.risk.toFixed(2)}, ${n.exposure}`, n.public.length ? `public path: ${n.public.join(', ')}` : '', n.data.length ? `personal data: ${n.data.join(', ')}` : ''] : [n.owner ? `owner ${n.owner}` : '']
    const lines = graph.edges.filter(e => e.from === n.id || e.to === n.id)
    about.replaceChildren(el('code', { className: `tag ${n.label || ''}` }, name(n)), el('div', { className: 'dim' }, facts.filter(Boolean).join('. ')),
      el('ul', {}, ...lines.slice(0, 40).map(e => el('li', {}, `${e.from === n.id ? e.kind : BACK[e.kind]} `, el('code', {}, name(by.get(e.from === n.id ? e.to : e.from))), el('span', { className: 'dim' }, ` (${e.why})`)))),
      ...(lines.length > 40 ? [el('div', { className: 'dim' }, `and ${lines.length - 40} more`)] : []))
  }

  return next => { graph = next; draw() }
}
