package guard

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"pramaan/lab/capture"
)

const (
	Observe   = "observe"
	Alert     = "alert"
	Challenge = "challenge"
	RateLimit = "rate_limit"
	Block     = "block"

	Owns      = "OWNS"
	Granted   = "GRANTED"
	Mentioned = "MENTIONED"

	alertAt       = 0.40
	minIdentities = 5
	window        = 24 * time.Hour
	maxObjects    = 5000
)

var ladder = []struct {
	at     float64
	action string
}{{0.85, Block}, {0.75, RateLimit}, {0.60, Challenge}, {alertAt, Alert}}

type Edge struct {
	Identity   string  `json:"identity"`
	Type       string  `json:"type"`
	Object     string  `json:"object"`
	Kind       string  `json:"kind"`
	Confidence float64 `json:"confidence"`
	Source     string  `json:"source"`
	at         string
}

type Slot struct {
	Privacy    float64 `json:"privacy"`
	Identities int     `json:"identities"`
}

type Route struct {
	Label       string  `json:"label"`
	Sensitivity float64 `json:"sensitivity"`
}

type Model struct {
	Version string            `json:"version"`
	Fields  map[string]string `json:"fields"`
	Slots   map[string]Slot   `json:"slots"`
	Aliases map[string]string `json:"aliases"`
	Routes  map[string]Route  `json:"routes"`
	Staff   map[string]int    `json:"staff"`

	Flows          map[string]map[string]Step   `json:"flows"`
	FollowUps      map[string]FollowUp          `json:"follow_ups"`
	Volumes        map[string]map[string]Bounds `json:"volumes"`
	SecretFailures map[string]int               `json:"secret_failures"`
	Crowds         map[string]int               `json:"crowds"`
	Contracts      map[string]Contract          `json:"contracts"`
	Providers      map[string]Provider          `json:"providers"`
	Keys           map[string]Key               `json:"keys"`
	StaffRoles     []string                     `json:"staff_roles"`
	Edges          []Edge                       `json:"edges"`
}

type Signal struct {
	Name     string  `json:"name"`
	Weight   float64 `json:"weight"`
	Strength float64 `json:"strength"`
	Text     string  `json:"text"`
}

type Decision struct {
	RequestID string   `json:"request_id"`
	Time      string   `json:"time"`
	Identity  string   `json:"identity"`
	Source    string   `json:"source"`
	Kind      string   `json:"kind,omitempty"`
	Direction string   `json:"direction,omitempty"`
	Seen      string   `json:"id_seen_in,omitempty"`
	SeenAt    string   `json:"id_seen_at,omitempty"`
	Role      string   `json:"role,omitempty"`
	Route     string   `json:"route"`
	Label     string   `json:"label,omitempty"`
	Type      string   `json:"object_type,omitempty"`
	Object    string   `json:"object,omitempty"`
	Distinct  int      `json:"distinct_unowned,omitempty"`
	Risk      float64  `json:"risk"`
	Action    string   `json:"action"`
	Applied   string   `json:"applied"`
	Signals   []Signal `json:"signals,omitempty"`
	OWASP     string   `json:"owasp,omitempty"`
	Learning  bool     `json:"learning,omitempty"`
	Status    int      `json:"status,omitempty"`
	Model     string   `json:"model"`
	Micros    int64    `json:"guard_micros,omitempty"`
	Policy    int      `json:"policy,omitempty"`
	ActionID  string   `json:"action_id,omitempty"`
	Why       string   `json:"why,omitempty"`
	Refused   bool     `json:"refused,omitempty"`

	unowned, strict bool
	own             int
	targets         []string
}

type object struct{ kind, id string }

type person struct {
	edges      map[object]Edge
	live       map[object]Edge
	unowned    map[object]time.Time
	incomplete map[string]bool
	streak     map[string]int
	step       map[string]string
	foreign    map[object]time.Time
	shown      map[string]object
}

type Engine struct {
	mu     sync.Mutex
	model  Model
	people map[string]*person
	owners map[object]map[string]float64
	memory memory

	approved, noRelease []string
	tuned               bool
}

func LoadModel(path string) (Model, error) {
	var m Model
	if path == "" {
		return Model{Version: "empty"}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, fmt.Errorf("%s: %w", path, err)
	}
	if m.Version == "" {
		return m, fmt.Errorf("%s: model has no version", path)
	}
	return m, nil
}

func New(m Model) *Engine {
	g := &Engine{model: m, people: map[string]*person{}, owners: map[object]map[string]float64{}, memory: newMemory()}
	for _, e := range m.Edges {
		g.add(e)
	}
	return g
}

func (g *Engine) person(id string) *person {
	p := g.people[id]
	if p == nil {
		p = &person{map[object]Edge{}, map[object]Edge{}, map[object]time.Time{}, map[string]bool{}, map[string]int{}, map[string]string{}, map[object]time.Time{}, map[string]object{}}
		g.people[id] = p
	}
	return p
}

func rank(kind string) int { return slices.Index([]string{Mentioned, Granted, Owns}, kind) }

func (g *Engine) add(e Edge) {
	p, key := g.person(e.Identity), object{e.Type, e.Object}
	old, known := p.edges[key]
	if known && (rank(old.Kind) > rank(e.Kind) || (old.Kind == e.Kind && old.Confidence >= e.Confidence)) {
		return
	}
	if !known && len(p.edges) >= maxObjects {
		p.incomplete[e.Type] = true
		return
	}
	p.edges[key] = e
	if e.Kind == Owns {
		if g.owners[key] == nil {
			g.owners[key] = map[string]float64{}
		}
		g.owners[key][e.Identity] = e.Confidence
	}
	if e.Kind != Mentioned {
		delete(p.unowned, key)
	}
}

func (g *Engine) Version() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.model.Version
}

func (g *Engine) Tune(approved, noRelease []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.approved, g.noRelease, g.tuned = approved, noRelease, true
}

// the old model's edges go, what was learned live stays
func (g *Engine) Swap(m Model) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.model, g.owners = m, map[object]map[string]float64{}
	for _, p := range g.people {
		p.edges = map[object]Edge{}
	}
	for _, e := range m.Edges {
		g.add(e)
	}
	for _, p := range g.people {
		for _, e := range p.live {
			g.add(e)
		}
	}
}

func (g *Engine) Restore(events []*capture.Event) {
	for _, e := range events {
		g.Finish(e, g.Decide(e))
	}
}

func (g *Engine) typeOf(noun string) string {
	if a, ok := g.model.Aliases[noun]; ok {
		return a
	}
	return noun
}

type use struct {
	slot, step string
	object     object
}

const maxUses = 64

func (g *Engine) uses(e *capture.Event) []use {
	var out []use
	for i, p := range e.PathParams {
		if p.Class != "word" {
			var at int
			_, _ = fmt.Sscan(p.Name, &at)
			out = append(out, use{fmt.Sprintf("p%d", i+1), p.Step, object{g.typeOf(routeNoun(e.Path, at)), p.Value}})
		}
	}
	for _, p := range e.Query {
		if p.Value != "" {
			out = append(out, use{"q:" + p.Name, p.Step, object{g.typeOf(FieldNoun(e.Path, p.Name)), p.Value}})
		}
	}
	for _, f := range e.RequestFields {
		for _, v := range f.Values {
			if len(out) >= maxUses {
				return out
			}
			out = append(out, use{"b:" + f.Path, "", object{g.typeOf(FieldNoun(e.Path, f.Path)), v}})
		}
	}
	return out
}

func (g *Engine) Decide(e *capture.Event) Decision {
	g.mu.Lock()
	defer g.mu.Unlock()
	route := e.Method + " " + Shape(e.Path)
	d := Decision{RequestID: e.RequestID, Time: e.Time, Identity: e.Identity.ID, Source: e.Source, Direction: e.Direction, Role: e.Identity.Role, Route: route,
		Label: g.model.Routes[route].Label, Action: Observe, Applied: Observe, Model: g.model.Version}
	at, err := time.Parse(time.RFC3339Nano, e.Time)
	if e.Direction == "outbound" || err != nil {
		return d
	}
	c := g.read(e, at)
	if c.secret != "" {
		for _, t := range c.targets() {
			d.targets = append(d.targets, t.id)
		}
	}
	plain, unowned, strict := d, false, false
	if e.Identity.Verified {
		p := g.person(e.Identity.ID)
		for _, u := range c.uses {
			n := g.judge(plain, p, u, e, at)
			unowned, strict = unowned || n.unowned, strict || n.strict
			if n.Risk > d.Risk {
				d = n
			}
		}
	}
	key := g.key(plain, c)
	strict = strict || key.strict
	for _, n := range append(g.abuse(plain, c), key) {
		if worse(n, d) {
			d = n
		}
	}
	d.unowned, d.strict = unowned, strict
	return d
}

func (g *Engine) judge(d Decision, p *person, u use, e *capture.Event, at time.Time) Decision {
	slotKey := e.Method + " " + Family(e.Path) + " " + u.slot
	switch u.step {
	case "+1", "small":
		if p.step[slotKey] == u.step {
			p.streak[slotKey]++
		} else {
			p.streak[slotKey] = 1
		}
	case "same", "":
	default:
		p.streak[slotKey] = 0
	}
	if u.step != "same" {
		p.step[slotKey] = u.step
	}
	edge, seen := p.edges[u.object]
	if seen && edge.Kind != Mentioned {
		return d
	}
	info := g.model.Routes[d.Route]
	slot, known := g.model.Slots[slotKey]
	gate, learning := slot.Privacy, false
	if !known || slot.Identities < minIdentities {
		learning, gate = true, 0.5
		if info.Sensitivity >= 0.7 {
			gate = 0.9
		}
		if strings.HasPrefix(u.slot, "b:") {
			gate = 0
		}
	}
	proof := 0
	if learning {
		if proof = p.proof(u.object.kind, at); proof >= 2 && g.mayStop(d, at) {
			learning, gate = false, 1
		}
	}
	usual, staff := g.model.Staff[d.Role+" "+slotKey]
	if staff {
		gate = max(gate, 0.9)
	}
	distinct := 0
	if gate >= 0.5 {
		if len(p.unowned) < maxObjects {
			p.unowned[u.object] = at
		}
		for o, last := range p.unowned {
			if at.Sub(last) > window {
				delete(p.unowned, o)
			} else if o.kind == u.object.kind {
				distinct++
			}
		}
	}

	// staff may open records they do not own, up to twice their role's usual day
	if staff && distinct <= 2*usual {
		return d
	}
	missing := Signal{"no_ownership", 0.30, 1, "no sign that this user was given access to this " + u.object.kind}
	if p.incomplete[u.object.kind] {
		missing.Strength = 0
	} else if seen {
		missing.Text += "; the ID was only seen in " + edge.Source
	}
	signals := []Signal{missing}
	owner := 0.0
	if staff {
		signals = append(signals, Signal{"above_role", 0.40, min(1, float64(distinct)/float64(2*usual)-0.5), fmt.Sprintf("%d records in a day, the role usually opens %d", distinct, usual)})
	}
	for id, c := range g.owners[u.object] {
		if id != d.Identity {
			owner = max(owner, c)
		}
	}
	signals = append(signals,
		Signal{"other_owner", 0.55, owner, "this " + u.object.kind + " belongs to someone else"},
		Signal{"many_objects", 0.60, min(1, max(0, float64(distinct-1)/4)), fmt.Sprintf("%d different %s records without ownership in 24 hours", distinct, u.object.kind)},
		Signal{"answers_of_others", 0.65, min(1, float64(proof)/2), fmt.Sprintf("the answers for %d of these records contained data that belongs to other users", proof)},
		Signal{"regular_steps", 0.35, b2f(p.streak[slotKey] >= 2), "the IDs change in regular steps"},
		Signal{"risky_route", 0.15, b2f(info.Label == "zombie" || info.Label == "shadow"), "the API is labelled " + info.Label})
	signals = slices.DeleteFunc(signals, func(s Signal) bool { return s.Strength == 0 })
	rest, independent := 1.0, 0
	for _, s := range signals {
		rest *= 1 - s.Weight*s.Strength
		if s.Name != "no_ownership" {
			independent++
		}
	}
	d.Risk = math.Round(gate*(1-rest)*1000) / 1000
	d.unowned, d.strict = gate >= 0.5, !learning && owner >= 0.9 && missing.Strength > 0
	d.Type, d.Object, d.Distinct, d.Learning = u.object.kind, u.object.id, distinct, learning
	for _, l := range ladder {
		if d.Risk >= l.at {
			d.Action = l.action
			break
		}
	}
	if d.Action != Observe && (distinct <= 1 || learning) {
		d.Action = Alert
	}
	if d.Action == Block && independent < 2 {
		d.Action = RateLimit
	}
	if d.Risk > 0 {
		d.Signals = signals
	}
	if d.Action != Observe {
		d.Kind, d.OWASP = "object_access", apiObject
	}
	if seen {
		d.Seen, d.SeenAt = edge.Source, edge.at
	}
	return d
}

func worse(a, b Decision) bool {
	if level(a.Action) != level(b.Action) {
		return level(a.Action) > level(b.Action)
	}
	return a.Risk > b.Risk
}

// looks at the response, then learns from it if nothing was wrong
func (g *Engine) Finish(e *capture.Event, d Decision) Decision {
	d.Status = e.Status
	if e.Refused {
		return d
	}
	at, err := time.Parse(time.RFC3339Nano, e.Time)
	if err != nil {
		return d
	}
	g.mu.Lock()
	c, plain := g.read(e, at), d
	plain.Kind, plain.Risk, plain.Signals, plain.OWASP, plain.Action = "", 0, nil, "", Observe
	if e.Direction == "outbound" {
		d = g.provider(plain, c)
		g.mu.Unlock()
		return d
	}
	g.remember(c, d)
	for _, n := range append(g.spread(plain, c), g.exposure(plain, c), g.answered(plain, c)) {
		if worse(n, d) {
			d = n
		}
	}
	g.mu.Unlock()
	g.Learn(e, d)
	return d
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// never learn from a suspicious request, or an attack teaches false ownership
func (g *Engine) Learn(e *capture.Event, d Decision) {
	if !e.Identity.Verified || e.Status < 200 || e.Status > 299 || d.Risk >= alertAt {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.person(e.Identity.ID)
	route := e.Method + " " + Shape(e.Path)
	echoed, scoped, allowed := map[string]bool{}, false, true
	for _, u := range g.uses(e) {
		echoed[u.object.id] = true
		if u.slot[0] != 'b' {
			scoped = true
			if edge, ok := p.edges[u.object]; !ok || edge.Kind == Mentioned {
				allowed = false
			}
		}
	}
	for _, f := range e.ResponseFields {
		field := route + " " + f.Path
		kind, confidence := Mentioned, 1.0
		switch learned := g.model.Fields[field]; {
		case !scoped && learned == "self":
			kind = Owns
		case scoped && allowed && learned != "shared":
			kind, confidence = Owns, 0.9
		}
		noun := g.typeOf(FieldNoun(e.Path, f.Path))
		if e.Truncated && !e.CutRequest && kind == Owns {
			p.incomplete[noun] = true
		}
		for _, v := range f.Values {
			if !echoed[v] {
				edge := Edge{e.Identity.ID, noun, v, kind, confidence, field, e.Time}
				g.grant(p, edge)
			}
		}
	}
}
