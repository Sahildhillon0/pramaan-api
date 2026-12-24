package guard

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"pramaan/lab/capture"
)

const (
	apiObject   = "API1:2023 Broken Object Level Authorization"
	apiAuth     = "API2:2023 Broken Authentication"
	apiProperty = "API3:2023 Broken Object Property Level Authorization"
	apiResource = "API4:2023 Unrestricted Resource Consumption"
	apiFunction = "API5:2023 Broken Function Level Authorization"
	apiFlow     = "API6:2023 Unrestricted Access to Sensitive Business Flows"
	apiProvider = "API10:2023 Unsafe Consumption of APIs"

	maxHits       = 2000
	maxTrails     = 100000
	maxLives      = 100000
	releasePeople = 5
	releaseShare  = 0.5
)

type Contract struct {
	Roles      []string       `json:"roles"`
	Privileged bool           `json:"privileged"`
	State      string         `json:"state"`
	Fields     []string       `json:"fields"`
	Records    map[string]int `json:"records"`
}

type Bounds struct {
	Median float64 `json:"median"`
	MAD    float64 `json:"mad"`
	Max    float64 `json:"max"`
}

type Step struct {
	After    []string `json:"after"`
	Once     bool     `json:"once"`
	Approved bool     `json:"approved"`
}

type FollowUp struct {
	Slot     string `json:"slot"`
	Then     string `json:"then"`
	ThenSlot string `json:"then_slot"`
}

type Provider struct {
	Requests int                 `json:"requests"`
	Bytes    int                 `json:"bytes"`
	Content  []string            `json:"content"`
	Status   []int               `json:"status"`
	Fields   map[string][]string `json:"fields"`
}

// where a partner normally uses its key
type Key struct {
	Requests int      `json:"requests"`
	Sources  []string `json:"sources"`
	Clients  []string `json:"clients"`
	Routes   []string `json:"routes"`
}

type hit struct {
	at    time.Time
	value string
	bad   bool
	from  string
}

type life struct {
	source string
	at     time.Time
	done   map[string]int
}

type memory struct {
	trails map[string][]hit
	lives  map[string]*life
	closed map[string]time.Time
	next   time.Time
}

func newMemory() memory {
	return memory{trails: map[string][]hit{}, lives: map[string]*life{}, closed: map[string]time.Time{}}
}

func (m *memory) add(key string, h hit) {
	hits := append(m.trails[key], h)
	if len(hits) > maxHits {
		hits = slices.Clone(hits[len(hits)-maxHits:])
	}
	m.trails[key] = hits
}

func (m *memory) since(key string, at time.Time, span time.Duration) []hit {
	hits := m.trails[key]
	i, _ := slices.BinarySearchFunc(hits, at.Add(-span), func(h hit, t time.Time) int { return h.at.Compare(t) })
	return hits[i:]
}

func distinct(hits []hit, keep func(hit) bool) int {
	seen := map[string]bool{}
	for _, h := range hits {
		if keep(h) {
			seen[h.value] = true
		}
	}
	return len(seen)
}

func grow(n, from, to float64) float64 { return min(1, max(0, (n-from)/(to-from))) }

type call struct {
	e      *capture.Event
	at     time.Time
	route  string
	family string
	actor  string
	uses   []use
	secret string
}

func (g *Engine) read(e *capture.Event, at time.Time) call {
	c := call{e: e, at: at, route: e.Method + " " + Shape(e.Path), family: e.Method + " " + Family(e.Path), actor: e.Identity.ID, uses: g.uses(e)}
	if c.actor == "" {
		c.actor = e.Source
	} else if e.Identity.Kind == "partner" {
		// a thief and the partner share the key, so each place is counted alone
		c.actor += "|" + e.Source
	}
	for _, f := range e.RequestFields {
		if capture.IsSecret(f.Path) {
			c.secret = f.Path
		}
	}
	return c
}

func (c call) targets() []object {
	var out []object
	for _, u := range c.uses {
		if u.slot[0] == 'b' {
			out = append(out, u.object)
		}
	}
	return out
}

func writes(method string) bool {
	return method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE"
}

type rule struct {
	kind, owasp, top string
	first            bool
}

const (
	crowdFloor  = 10
	crowdSpread = 5
)

// many addresses doing a little each, so only a person may act on it
func (g *Engine) spread(d Decision, c call) []Decision {
	var out []Decision
	look := func(key, name, what string, open func(hit) bool) {
		usual, known := g.model.Crowds[name]
		if !known {
			return
		}
		hits := g.memory.since(key, c.at, time.Hour)
		last, from := map[string]bool{}, map[string]map[string]bool{}
		for _, h := range hits {
			last[h.value] = open(h)
		}
		for _, h := range hits {
			if last[h.value] {
				if from[h.from] == nil {
					from[h.from] = map[string]bool{}
				}
				from[h.from][h.value] = true
			}
		}
		// one busy address is judged on its own
		left := map[string]bool{}
		for source, values := range from {
			if len(values) >= 4 {
				delete(from, source)
				continue
			}
			maps.Copy(left, values)
		}
		n, limit := float64(len(left)), float64(max(crowdFloor, 3*usual))
		share := n / float64(max(1, len(last)))
		if n < limit || len(from) < crowdSpread {
			return
		}
		out = append(out, g.score(d, rule{kind: "spread_attack", owasp: apiAuth, top: Alert}, []Signal{
			{"many_together", 0.70, grow(n, limit/2, 2*limit) * grow(share, 0.2, 0.5), fmt.Sprintf("%s for %d different accounts in an hour from %d addresses, the busiest normal hour had %d", what, len(left), len(from), usual)},
			{"mostly_failing", 0.45, grow(share, 0.5, 0.9), fmt.Sprintf("%.0f%% of all accounts tried in this hour", share*100)}, g.risky(d)}))
	}
	good := c.e.Status >= 200 && c.e.Status < 300
	if c.secret != "" && !good && c.e.Status < 500 {
		look("alltries|"+c.family, "tries "+c.family, "sign-in failed", func(h hit) bool { return h.bad })
	}
	if f, ok := g.model.FollowUps[c.route]; ok && good {
		look("allstarted|"+c.route, "started "+c.route, "this step was started and not finished", func(h hit) bool {
			done, ok := g.memory.closed[f.Then+"|"+h.value]
			return !ok || done.Before(h.at)
		})
	}
	return out
}

func (g *Engine) score(d Decision, r rule, signals []Signal) Decision {
	signals = slices.DeleteFunc(signals, func(s Signal) bool { return s.Strength <= 0 })
	if len(signals) == 0 {
		return d
	}
	rest := 1.0
	for _, s := range signals {
		rest *= 1 - s.Weight*s.Strength
	}
	d.Kind, d.Signals, d.Risk = r.kind, signals, math.Round((1-rest)*1000)/1000
	d.Action = Observe
	for _, l := range ladder {
		if d.Risk >= l.at {
			d.Action = l.action
			break
		}
	}
	if d.Action == Observe {
		return d
	}
	d.OWASP = r.owasp
	if r.first {
		d.Action = Alert
	}
	if len(signals) < 2 && level(d.Action) > level(RateLimit) {
		d.Action = RateLimit
	}
	if r.top != "" && level(d.Action) > level(r.top) {
		d.Action = r.top
	}
	return d
}

func level(action string) int {
	return slices.Index([]string{Observe, Alert, Challenge, RateLimit, Block}, action)
}

func (g *Engine) risky(d Decision) Signal {
	return Signal{"risky_route", 0.15, b2f(d.Label == "zombie" || d.Label == "shadow"), "the API is labelled " + d.Label}
}

func (g *Engine) abuse(d Decision, c call) []Decision {
	out := []Decision{g.role(d, c), g.flow(d, c), g.flood(d, c), g.volume(d, c)}
	if c.secret != "" {
		out = append(out, g.stuffing(d, c), g.guessing(d, c))
	}
	return out
}

// a partner that moves looks like a thief at first, so this only alerts unless the API is strict
func (g *Engine) key(d Decision, c call) Decision {
	k, ok := g.model.Keys[c.e.Identity.ID]
	if !ok || c.e.Identity.Kind != "partner" || slices.Contains(k.Sources, c.e.Source) {
		return d
	}
	var first time.Time
	both := false
	for _, h := range g.memory.since("places|"+c.e.Identity.ID, c.at, window) {
		if h.value == c.e.Source && first.IsZero() {
			first = h.at
		}
		both = both || !first.IsZero() && slices.Contains(k.Sources, h.value)
	}
	d = g.score(d, rule{kind: "key_misuse", owasp: apiAuth, top: Alert}, []Signal{
		{"new_address", 0.50, 1, "this partner key was used from an address the partner has not used before"},
		{"new_program", 0.35, b2f(!slices.Contains(k.Clients, c.e.Client)), "the calling program is new as well"},
		{"new_api", 0.30, b2f(!slices.Contains(k.Routes, c.route)), "this partner has not used this API before"},
		{"both_active", 0.55, b2f(both), "the partner kept calling from its usual address at the same time"}, g.risky(d)})
	d.strict = true
	return d
}

func (g *Engine) stuffing(d Decision, c call) Decision {
	hits := g.memory.since("tries|"+c.family+"|"+c.e.Source, c.at, window)
	worked := map[string]bool{}
	for _, h := range hits {
		worked[h.value] = worked[h.value] || !h.bad
	}
	failed := distinct(hits, func(h hit) bool { return !worked[h.value] })
	good := len(worked) - failed
	if failed < 4 {
		return d
	}
	share := float64(failed) / float64(failed+good)
	return g.score(d, rule{kind: "credential_stuffing", owasp: apiAuth}, []Signal{
		{"many_accounts_failed", 0.70, grow(float64(failed), 3, 10) * grow(share, 0.2, 0.5), fmt.Sprintf("sign-in failed for %d different accounts from one source", failed)},
		{"mostly_failing", 0.45, grow(share, 0.5, 0.9), fmt.Sprintf("%.0f%% of the accounts tried did not work", share*100)}, g.risky(d)})
}

func (g *Engine) guessing(d Decision, c call) Decision {
	best := d
	for _, t := range c.targets() {
		hits, own := g.memory.since("fails|"+c.family+"|"+t.id, c.at, window), 0
		for _, h := range hits {
			if h.value == c.e.Source {
				own++
			}
		}
		fails := len(hits)
		usual := max(2, g.model.SecretFailures[c.family])
		name := FieldNoun(c.e.Path, c.secret)
		n := g.score(d, rule{kind: "code_guessing", owasp: apiAuth}, []Signal{
			{"same_account_failures", 0.70, grow(float64(fails), 2, 8), fmt.Sprintf("%d wrong %s attempts in a row for one account", fails, name)},
			{"above_usual", 0.50, grow(float64(fails), float64(usual), float64(usual*4)), fmt.Sprintf("users usually need at most %d wrong attempts", usual)}, g.risky(d)})
		n.Type, n.Object, n.own = t.kind, t.id, own
		if n.Risk > best.Risk {
			best = n
		}
	}
	return best
}

func (g *Engine) flood(d Decision, c call) Decision {
	f, ok := g.model.FollowUps[c.route]
	if !ok {
		return d
	}
	open, all := map[string]bool{}, map[string]bool{}
	for _, h := range g.memory.since("started|"+c.route+"|"+c.actor, c.at, time.Hour) {
		all[h.value] = true
		if done, ok := g.memory.closed[f.Then+"|"+h.value]; !ok || done.Before(h.at) {
			open[h.value] = true
		}
	}
	share := float64(len(open)) / float64(max(1, len(all)))
	return g.score(d, rule{kind: "flow_flood", owasp: apiFlow, first: len(open) < 4}, []Signal{
		{"many_unfinished", 0.70, grow(float64(len(open)), 3, 10), fmt.Sprintf("this step was started for %d different records in an hour and never finished", len(open))},
		{"never_followed", 0.45, b2f(len(open) >= 4) * grow(share, 0.5, 0.9), "normal users continue with " + f.Then}, g.risky(d)})
}

func (g *Engine) flow(d Decision, c call) Decision {
	best := d
	if !writes(c.e.Method) {
		return d
	}
	for _, u := range c.uses {
		l := g.memory.lives[u.object.id]
		if l == nil {
			continue
		}
		step, ok := g.model.Flows[l.source][c.route]
		if !ok {
			continue
		}
		var missing []string
		for _, a := range step.After {
			if l.done[a] == 0 {
				missing = append(missing, a)
			}
		}
		again := 0
		if step.Once {
			again = l.done[c.route]
		}
		if len(missing) == 0 && again == 0 {
			continue
		}
		mine := len(g.memory.since("broke|"+c.route+"|"+c.actor, c.at, window)) + 1
		signals := []Signal{
			{"step_skipped", 0.60, b2f(len(missing) > 0), "came without " + strings.Join(missing, " and ")},
			{"step_repeated", 0.60, b2f(again > 0), fmt.Sprintf("already done for this %[2]s, %[1]d times so far, normally once", again, u.object.kind)},
			{"broken_before", 0.55, grow(float64(mine), 1, 4), fmt.Sprintf("this user broke the usual order %d times in 24 hours", mine)}, g.risky(d)}
		r := rule{kind: "flow_abuse", owasp: apiFlow, first: mine <= 1}
		approved := step.Approved
		if g.tuned {
			approved = slices.Contains(g.approved, c.route)
		}
		if !approved {
			r.top = Alert
		}
		broke, used := g.crowd(c)
		if !slices.Contains(g.noRelease, c.route) && broke >= releasePeople && float64(broke) >= releaseShare*float64(used) {
			r.top = Alert
			signals = append(signals, Signal{"maybe_release", 0, 1, fmt.Sprintf("%d of %d users changed together, this may be a new release", broke, used)})
		}
		n := g.score(d, r, signals)
		n.Type, n.Object = u.object.kind, u.object.id
		if n.Risk > best.Risk {
			best = n
		}
	}
	return best
}

func (g *Engine) crowd(c call) (broke, used int) {
	any := func(hit) bool { return true }
	return distinct(g.memory.since("broke|"+c.route, c.at, 2*time.Hour), any), distinct(g.memory.since("used|"+c.route, c.at, 2*time.Hour), any)
}

func (g *Engine) role(d Decision, c call) Decision {
	k, ok := g.model.Contracts[c.route]
	if !ok || !k.Privileged || slices.Contains(k.Roles, d.Role) {
		return d
	}
	if !c.e.Identity.Verified {
		return d
	}
	n := len(g.memory.since("role|"+c.route+"|"+c.actor, c.at, window)) + 1
	return g.score(d, rule{kind: "role_abuse", owasp: apiFunction, first: n <= 1}, []Signal{
		{"role", 0.60, 1, fmt.Sprintf("this API is normally used only by %s, not by %s", strings.Join(k.Roles, " and "), d.Role)},
		{"repeated", 0.50, grow(float64(n), 1, 4), fmt.Sprintf("called %d times in 24 hours", n)},
		{"sensitive_data", 0.30, g.model.Routes[c.route].Sensitivity, "the API returns personal data"}, g.risky(d)})
}

func (g *Engine) volume(d Decision, c call) Decision {
	best := d
	hits := g.memory.since("calls|"+c.route+"|"+c.actor, c.at, 7*24*time.Hour)
	for _, w := range []struct {
		name  string
		span  time.Duration
		floor float64
	}{{"5 minutes", 5 * time.Minute, 30}, {"an hour", time.Hour, 60}, {"a day", 24 * time.Hour, 200}, {"a week", 7 * 24 * time.Hour, 500}} {
		b, ok := g.model.Volumes[c.route][strconv.Itoa(int(w.span.Seconds()))]
		if !ok {
			continue
		}
		limit := max(w.floor, 3*b.Max, b.Median+6*1.4826*b.MAD)
		i, _ := slices.BinarySearchFunc(hits, c.at.Add(-w.span), func(h hit, t time.Time) int { return h.at.Compare(t) })
		n := float64(len(hits)-i) + 1
		if n <= limit {
			continue
		}
		s := g.score(d, rule{kind: "heavy_use", owasp: apiResource}, []Signal{
			{"far_above_usual", 0.80, min(1, 0.5+0.5*(n/limit-1)), fmt.Sprintf("%.0f calls in %s, the busiest normal user made %.0f", n, w.name, b.Max)},
			{"sensitive_data", 0.30, g.model.Routes[c.route].Sensitivity, "the API returns personal data"}, g.risky(d)})
		if s.Risk > best.Risk {
			best = s
		}
	}
	return best
}

// a response problem is the API's fault, so it never goes above alert
func (g *Engine) exposure(d Decision, c call) Decision {
	k, ok := g.model.Contracts[c.route]
	if !ok || k.State != "active" || c.e.Status < 200 || c.e.Status > 299 {
		return d
	}
	var extra, types []string
	worst, records, record := 0.0, 0.0, ""
	for _, f := range c.e.ResponseFields {
		for kind, n := range f.Sensitive {
			if !slices.Contains(k.Fields, f.Path) && float64(n) >= 0.8*float64(f.Count) {
				extra, types = append(extra, f.Path), append(types, kind)
				worst = max(worst, dataRisk[kind])
			}
		}
		if usual := k.Records[f.Path]; usual > 0 && f.Count >= 10 {
			if s := grow(float64(f.Count), float64(3*usual), float64(10*usual)); s > records {
				records, record = s, fmt.Sprintf("returned %d records, the usual maximum is %d", f.Count, usual)
			}
		}
	}
	slices.Sort(extra)
	slices.Sort(types)
	return g.score(d, rule{kind: "data_exposure", owasp: apiProperty, top: Alert}, []Signal{
		{"new_sensitive_field", 0.60, b2f(len(extra) > 0), "returned " + strings.Join(extra, ", ") + ", which this API does not normally return"},
		{"data_type", 0.40, worst, "contains " + strings.Join(types, ", ")},
		{"many_records", 0.60, records, record}})
}

var dataRisk = map[string]float64{"aadhaar": 1, "card": 1, "pan": 0.9, "account": 0.7, "upi": 0.5, "phone": 0.5, "email": 0.4, "ifsc": 0.2}

func (g *Engine) provider(d Decision, c call) Decision {
	p, ok := g.model.Providers[c.e.Host+" "+c.route]
	if !ok || p.Requests < 20 {
		return d
	}
	var active, changed, fresh []string
	for _, f := range c.e.ResponseFields {
		if f.Active {
			active = append(active, f.Path)
		}
		if known, seen := p.Fields[f.Path]; !seen {
			fresh = append(fresh, f.Path)
		} else if !slices.Contains(known, f.Class) && f.Class != "null" {
			changed = append(changed, f.Path)
		}
	}
	return g.score(d, rule{kind: "unsafe_provider", owasp: apiProvider, top: Alert}, []Signal{
		{"active_content", 0.75, b2f(len(active) > 0), "script or active HTML in " + strings.Join(active, ", ")},
		{"redirect", 0.70, b2f(c.e.Redirect == "other_host"), "redirects to another host"},
		{"type_changed", 0.55, b2f(len(changed) > 0), "unexpected type in " + strings.Join(changed, ", ")},
		{"too_large", 0.55, b2f(c.e.ResponseBytes > max(10*p.Bytes, 16384)), fmt.Sprintf("%d bytes, the usual maximum is %d", c.e.ResponseBytes, p.Bytes)},
		{"content_type", 0.40, b2f(c.e.Status < 300 && !slices.Contains(p.Content, c.e.Content)), "content type is " + c.e.Content},
		{"new_field", 0.20, b2f(len(fresh) > 0), "new field " + strings.Join(fresh, ", ")}})
}

func (g *Engine) remember(c call, d Decision) {
	good, m := c.e.Status >= 200 && c.e.Status < 300, &g.memory
	m.sweep(c.at)
	m.add("calls|"+c.route+"|"+c.actor, hit{at: c.at})
	if c.e.Identity.Kind == "partner" {
		m.add("places|"+c.e.Identity.ID, hit{at: c.at, value: c.e.Source})
	}
	if c.secret != "" && (good || c.e.Status >= 400 && c.e.Status < 500) {
		targets := c.targets()
		for _, t := range targets {
			m.add("tries|"+c.family+"|"+c.e.Source, hit{at: c.at, value: t.id, bad: !good})
			m.add("alltries|"+c.family, hit{c.at, t.id, !good, c.e.Source})
			if good && len(targets) > 1 {
				continue
			}
			if good {
				delete(m.trails, "fails|"+c.family+"|"+t.id)
			} else {
				m.add("fails|"+c.family+"|"+t.id, hit{at: c.at, value: c.e.Source, bad: true})
			}
		}
	}
	if d.Kind == "role_abuse" {
		m.add("role|"+c.route+"|"+c.actor, hit{at: c.at})
	}
	if !good || !writes(c.e.Method) {
		return
	}
	m.add("used|"+c.route, hit{at: c.at, value: c.actor})
	if d.Kind == "flow_abuse" {
		m.add("broke|"+c.route, hit{at: c.at, value: c.actor})
		m.add("broke|"+c.route+"|"+c.actor, hit{at: c.at})
	}
	used := map[string]bool{}
	for _, u := range c.uses {
		used[u.object.id] = true
		if l := m.lives[u.object.id]; l != nil {
			l.done[c.route]++
		}
		if f, ok := g.model.FollowUps[c.route]; ok && f.Slot == u.slot {
			m.add("started|"+c.route+"|"+c.actor, hit{at: c.at, value: u.object.id})
			m.add("allstarted|"+c.route, hit{at: c.at, value: u.object.id, from: c.e.Source})
		}
		m.closed[c.route+"|"+u.object.id] = c.at
	}
	for _, f := range c.e.ResponseFields {
		source := c.route + " " + f.Path
		if g.model.Flows[source] == nil {
			continue
		}
		for _, v := range f.Values {
			if !used[v] && m.lives[v] == nil {
				m.lives[v] = &life{source, c.at, map[string]int{}}
			}
		}
	}
}

// at most one sweep a minute, a full table must not slow every request
func (m *memory) sweep(at time.Time) {
	if at.Before(m.next) || len(m.trails) < maxTrails && len(m.lives) < maxLives && len(m.closed) < maxLives {
		return
	}
	m.next = at.Add(time.Minute)
	maps.DeleteFunc(m.trails, func(_ string, h []hit) bool { return at.Sub(h[len(h)-1].at) > window })
	maps.DeleteFunc(m.lives, func(_ string, l *life) bool { return at.Sub(l.at) > window })
	maps.DeleteFunc(m.closed, func(_ string, t time.Time) bool { return at.Sub(t) > window })
}
