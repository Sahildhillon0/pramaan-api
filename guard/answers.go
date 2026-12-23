package guard

import (
	"maps"
	"slices"
	"time"
)

func (p *person) proof(kind string, at time.Time) int {
	n := 0
	for o, last := range p.foreign {
		if o.kind == kind && at.Sub(last) <= window {
			n++
		}
	}
	return n
}

// staff see other people's data at work, and many users at once is more likely a new feature
func (g *Engine) mayStop(d Decision, at time.Time) bool {
	if slices.Contains(g.model.StaffRoles, d.Role) || d.Role == "partner" {
		return false
	}
	any := func(hit) bool { return true }
	hit, all := distinct(g.memory.since("foreign|"+d.Route, at, window), any), distinct(g.memory.since("opened|"+d.Route, at, window), any)
	return hit < releasePeople || float64(hit) < releaseShare*float64(all)
}

// the answer itself can show whose record it was
func (g *Engine) answered(d Decision, c call) Decision {
	if !c.e.Identity.Verified || c.e.Identity.Kind == "partner" || c.e.Status < 200 || c.e.Status > 299 {
		return d
	}
	p, asked := g.person(c.e.Identity.ID), map[string]bool{}
	var unknown []object
	history := true
	for _, u := range c.uses {
		asked[u.object.id] = true
		if edge, seen := p.edges[u.object]; u.slot[0] == 'p' && (!seen || edge.Kind == Mentioned) {
			unknown = append(unknown, u.object)
			history = history && g.model.Slots[c.family+" "+u.slot].Identities >= minIdentities
		}
	}
	if len(unknown) == 0 {
		return d
	}
	var own []object
	others := false
	for _, f := range c.e.ResponseFields {
		if g.model.Fields[c.route+" "+f.Path] == "shared" {
			continue
		}
		for _, v := range f.Values {
			key := object{g.typeOf(FieldNoun(c.e.Path, f.Path)), v}
			if edge, ok := p.edges[key]; ok && edge.Kind != Mentioned {
				own = append(own, key)
				continue
			}
			for id, sure := range g.owners[key] {
				others = others || !asked[v] && id != c.e.Identity.ID && sure >= 0.9
			}
		}
	}
	o := unknown[len(unknown)-1]
	if !others {
		if len(unknown) == 1 && len(own) > 0 && p.first(c.route, own, o) {
			g.grant(p, Edge{c.e.Identity.ID, o.kind, o.id, Granted, 0.6, "own data in the answer of " + c.route, c.e.Time})
		}
		if !history {
			g.memory.add("opened|"+c.route, hit{at: c.at, value: c.actor})
		}
		return d
	}
	if history {
		return d
	}
	g.memory.add("opened|"+c.route, hit{at: c.at, value: c.actor})
	maps.DeleteFunc(p.foreign, func(_ object, last time.Time) bool { return c.at.Sub(last) > window })
	for _, o := range unknown {
		if len(p.foreign) < maxObjects {
			p.foreign[o] = c.at
		}
	}
	g.memory.add("foreign|"+c.route, hit{at: c.at, value: c.actor})
	d = g.score(d, rule{kind: "object_access", owasp: apiObject, top: Alert}, []Signal{
		{"no_ownership", 0.30, 1, "no sign that this user was given access to this " + o.kind},
		{"answers_of_others", 0.65, 0.5, "the answer contained data that belongs to another user"}, g.risky(d)})
	d.Type, d.Object, d.Learning = o.kind, o.id, true
	return d
}

// an API that adds the caller's own details to every answer proves nothing
func (p *person) first(route string, own []object, o object) bool {
	fresh := true
	for _, k := range own {
		key := route + "|" + k.kind + "|" + k.id
		if old, ok := p.shown[key]; ok {
			fresh = fresh && old == o
		} else if len(p.shown) < maxObjects {
			p.shown[key] = o
		} else {
			return false
		}
	}
	return fresh
}

func (g *Engine) grant(p *person, e Edge) {
	key := object{e.Type, e.Object}
	if old, ok := p.live[key]; (ok || len(p.live) < maxObjects) && rank(old.Kind) < rank(e.Kind) {
		p.live[key] = e
	}
	g.add(e)
}
