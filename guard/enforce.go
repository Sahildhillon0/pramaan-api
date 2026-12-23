package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"pramaan/lab/capture"
)

const (
	Allow     = "allow"
	maxAction = 24 * time.Hour
	maxHeld   = 100000
)

type Policy struct {
	Version   int            `json:"version"`
	Model     string         `json:"model"`
	Enforce   []string       `json:"enforce"`
	Strict    []string       `json:"strict"`
	Approved  []string       `json:"approved_rules"`
	NoRelease []string       `json:"not_releases"`
	Seconds   map[string]int `json:"seconds"`
	PerMinute int            `json:"per_minute"`
	StepUp    string         `json:"step_up"`
}

type Scope struct {
	Identity string `json:"identity,omitempty"`
	Source   string `json:"source,omitempty"`
	Target   string `json:"target,omitempty"`
	Route    string `json:"route,omitempty"`
	Family   string `json:"family,omitempty"`
	Unowned  bool   `json:"unowned,omitempty"`
}

type Action struct {
	ID      string    `json:"id"`
	Level   string    `json:"level"`
	Scope   Scope     `json:"scope"`
	Reason  string    `json:"reason"`
	Request string    `json:"request_id"`
	Risk    float64   `json:"risk"`
	Policy  int       `json:"policy_version"`
	Created time.Time `json:"created_at"`
	Expires time.Time `json:"expires_at"`
	Repeat  int       `json:"repeat"`
	By      string    `json:"created_by"`
	Guard   string    `json:"guard,omitempty"`
}

type Override struct {
	ID      string    `json:"id"`
	Effect  string    `json:"effect"`
	Scope   Scope     `json:"scope"`
	Created time.Time `json:"created_at"`
	Expires time.Time `json:"expires_at"`
}

type Control struct {
	Seq       int64      `json:"seq"`
	Kill      bool       `json:"kill"`
	Policy    Policy     `json:"policy"`
	Overrides []Override `json:"overrides"`
	Cancelled []string   `json:"cancelled"`
}

func (c Control) Check() error {
	p := c.Policy
	for level, s := range p.Seconds {
		if !slices.Contains([]string{Challenge, RateLimit, Block}, level) || s < 1 || time.Duration(s)*time.Second > maxAction {
			return fmt.Errorf("policy %d: bad duration for %q", p.Version, level)
		}
	}
	if p.PerMinute < 0 || p.PerMinute > 600 {
		return errors.New("per_minute must be between 0 and 600")
	}
	for _, o := range c.Overrides {
		if o.Expires.IsZero() || o.Scope == (Scope{}) || !slices.Contains([]string{Allow, RateLimit, Block}, o.Effect) {
			return fmt.Errorf("override %s is not valid", o.ID)
		}
	}
	return nil
}

type Enforcer struct {
	Publish func(Action)
	Name    string

	mu       sync.Mutex
	engine   *Engine
	control  Control
	actions  map[Scope]*Action
	past     map[Scope][]time.Time
	served   map[string][]time.Time
	next     time.Time
	degraded bool
}

func NewEnforcer(g *Engine) *Enforcer {
	return &Enforcer{engine: g, actions: map[Scope]*Action{}, past: map[Scope][]time.Time{}, served: map[string][]time.Time{}}
}

func (f *Enforcer) Set(c Control) error {
	if err := c.Check(); err != nil {
		return err
	}
	f.engine.Tune(c.Policy.Approved, c.Policy.NoRelease)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.control = c
	maps.DeleteFunc(f.actions, func(_ Scope, a *Action) bool { return slices.Contains(c.Cancelled, a.ID) })
	return nil
}

func (f *Enforcer) Seq() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.control.Seq
}

func (f *Enforcer) Mode() (kill bool, routes, version int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.control.Kill, len(f.control.Policy.Enforce), f.control.Policy.Version
}

// without the shared store nobody else can see or undo a new block
func (f *Enforcer) Degraded(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.degraded = on
}

func (f *Enforcer) Add(a Action) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a.Expires.IsZero() || a.Expires.Sub(a.Created) > maxAction || slices.Contains(f.control.Cancelled, a.ID) {
		return
	}
	old := f.actions[a.Scope]
	if old == nil || old.ID == a.ID && level(a.Level) >= level(old.Level) || old.Expires.Before(a.Expires) {
		f.actions[a.Scope] = &a
	}
	if !slices.ContainsFunc(f.past[a.Scope], a.Created.Equal) {
		f.past[a.Scope] = append(f.past[a.Scope], a.Created)
	}
}

func (f *Enforcer) Active(at time.Time) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, a := range f.actions {
		if at.Before(a.Expires) {
			n++
		}
	}
	return n
}

func (s Scope) covers(e *capture.Event, d Decision) bool {
	return s != (Scope{}) && (s.Identity == "" || s.Identity == d.Identity) && (s.Source == "" || s.Source == d.Source) &&
		(s.Target == "" || slices.Contains(d.targets, s.Target)) && (s.Route == "" || s.Route == d.Route) &&
		(s.Family == "" || s.Family == e.Method+" "+Family(e.Path)) && (!s.Unowned || d.unowned)
}

func listed(routes []string, route string) bool {
	return slices.Contains(routes, "*") || slices.Contains(routes, route)
}

func scopes(d Decision, family string) []Scope {
	out := []Scope{{Source: d.Source, Family: family}}
	if d.Identity != "" {
		out = append(out, Scope{Identity: d.Identity, Route: d.Route})
		if d.unowned {
			out = append(out, Scope{Identity: d.Identity, Route: d.Route, Unowned: true})
		}
		if d.Role == "partner" {
			out = append(out, Scope{Identity: d.Identity, Source: d.Source, Route: d.Route})
			if d.unowned {
				out = append(out, Scope{Identity: d.Identity, Source: d.Source, Route: d.Route, Unowned: true})
			}
		}
	}
	for _, t := range d.targets {
		out = append(out, Scope{Target: t, Family: family}, Scope{Source: d.Source, Target: t, Family: family})
	}
	return out
}

// the smallest scope that stops this behaviour
func scopeFor(d Decision, family string) Scope {
	switch {
	case d.Kind == "code_guessing" && d.own >= 3:
		return Scope{Source: d.Source, Target: d.Object, Family: family}
	case d.Kind == "code_guessing":
		return Scope{Target: d.Object, Family: family}
	case d.Kind == "credential_stuffing" || d.Identity == "":
		return Scope{Source: d.Source, Family: family}
	case d.Role == "partner":
		return Scope{Identity: d.Identity, Source: d.Source, Route: d.Route, Unowned: d.Kind == "object_access"}
	default:
		return Scope{Identity: d.Identity, Route: d.Route, Unowned: d.Kind == "object_access"}
	}
}

func (f *Enforcer) Apply(e *capture.Event, d Decision) (Decision, *capture.Refusal) {
	at, err := time.Parse(time.RFC3339Nano, e.Time)
	if err != nil || e.Direction == "outbound" {
		return d, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	p, family := f.control.Policy, e.Method+" "+Family(e.Path)
	d.Policy = p.Version
	if f.control.Kill {
		d.Why = "kill_switch"
		return d, nil
	}
	var human *Override
	for i, o := range f.control.Overrides {
		if at.Before(o.Expires) && o.Scope.covers(e, d) && (human == nil || o.Created.After(human.Created)) {
			human = &f.control.Overrides[i]
		}
	}
	if human != nil {
		d.Why, d.ActionID = "override", human.ID
		if human.Effect == Allow {
			return d, nil
		}
		d.Applied = human.Effect
		return f.carry(e, d, at, human.Scope, human.Expires)
	}
	if !listed(p.Enforce, d.Route) {
		return d, nil
	}
	if d.strict && listed(p.Strict, d.Route) {
		d.Applied, d.Why, d.Refused = Block, "strict", true
		return d, refuse(d, 0, "")
	}

	var active *Action
	for _, s := range scopes(d, family) {
		if a := f.actions[s]; a != nil && at.Before(a.Expires) && (active == nil || level(a.Level) > level(active.Level)) {
			active = a
		}
	}
	want := d.Action
	if want == Challenge && (p.StepUp == "" || d.Identity == "" || d.Role == "partner") {
		want = RateLimit
	}
	scope := scopeFor(d, family)
	if want == Block && (f.degraded || d.Kind == "code_guessing" && scope.Source == "") {
		want = RateLimit
	}
	if level(want) >= level(Challenge) && (active == nil || level(want) > level(active.Level)) {
		active = f.act(scope, want, d, at)
	}
	if active == nil {
		d.Applied = d.Action
		return d, nil
	}
	d.Applied, d.ActionID, d.Why = active.Level, active.ID, "action"
	if active.Level == Challenge && e.Identity.AuthTime >= active.Created.Unix() {
		d.Applied, d.Why = Alert, "step_up_done"
		return d, nil
	}
	return f.carry(e, d, at, active.Scope, active.Expires)
}

func (f *Enforcer) act(s Scope, want string, d Decision, at time.Time) *Action {
	f.sweep(at)
	seconds := f.control.Policy.Seconds[want]
	if seconds == 0 {
		seconds = map[string]int{Challenge: 600, RateLimit: 900, Block: 900}[want]
	}
	a := &Action{Level: want, Scope: s, Reason: d.Kind, Request: d.RequestID, Risk: d.Risk, Policy: f.control.Policy.Version, Created: at, By: "system", Guard: f.Name}
	if old := f.actions[s]; old != nil && at.Before(old.Expires) {
		a.ID, a.Created, a.Repeat = old.ID, old.Created, old.Repeat
	} else {
		f.past[s] = slices.DeleteFunc(f.past[s], func(t time.Time) bool { return at.Sub(t) > window })
		a.Repeat = len(f.past[s])
		f.past[s] = append(f.past[s], at)
		sum := sha256.Sum256(fmt.Appendf(nil, "%+v %d", s, at.UnixNano()))
		a.ID = "act_" + hex.EncodeToString(sum[:6])
	}
	long := min(float64(maxAction), float64(seconds)*float64(time.Second)*math.Pow(2, float64(min(a.Repeat, 20))))
	a.Expires = at.Add(time.Duration(long))
	if limit := a.Created.Add(maxAction); a.Expires.After(limit) {
		a.Expires = limit
	}
	f.actions[s] = a
	if f.Publish != nil {
		f.Publish(*a)
	}
	return a
}

func (f *Enforcer) carry(e *capture.Event, d Decision, at time.Time, s Scope, until time.Time) (Decision, *capture.Refusal) {
	wait := until.Sub(at)
	if d.Applied == RateLimit {
		f.sweep(at)
		key := fmt.Sprintf("%+v", s)
		hits := slices.DeleteFunc(f.served[key], func(t time.Time) bool { return at.Sub(t) >= time.Minute })
		if len(hits) < max(1, f.control.Policy.PerMinute) {
			f.served[key] = append(hits, at)
			return d, nil
		}
		f.served[key] = hits
		wait = min(wait, time.Minute-at.Sub(hits[0]))
	}
	d.Refused = true
	return d, refuse(d, wait, f.control.Policy.StepUp)
}

func (f *Enforcer) sweep(at time.Time) {
	if at.Before(f.next) {
		return
	}
	f.next = at.Add(time.Minute)
	if len(f.actions)+len(f.served) >= maxHeld {
		f.next = at.Add(time.Second)
	}
	maps.DeleteFunc(f.actions, func(_ Scope, a *Action) bool { return !at.Before(a.Expires) })
	maps.DeleteFunc(f.past, func(_ Scope, t []time.Time) bool { return len(t) == 0 || at.Sub(t[len(t)-1]) > window })
	maps.DeleteFunc(f.served, func(_ string, t []time.Time) bool { return len(t) == 0 || at.Sub(t[len(t)-1]) > time.Minute })
}

// the reply never says what was detected
func refuse(d Decision, wait time.Duration, stepUp string) *capture.Refusal {
	body := map[string]any{"error": "request_refused", "message": "This request is not allowed.", "reference": d.RequestID}
	r := &capture.Refusal{Status: http.StatusForbidden, Header: map[string]string{"Content-Type": "application/json", "Cache-Control": "no-store"}}
	seconds := int(math.Ceil(wait.Seconds()))
	switch d.Applied {
	case Challenge:
		r.Status = http.StatusUnauthorized
		r.Header["WWW-Authenticate"] = `Bearer error="insufficient_user_authentication", error_description="Confirm it is you, then try again"`
		body["error"], body["message"], body["step_up"] = "step_up_required", "Confirm it is you, then try again.", stepUp
	case RateLimit:
		r.Status = http.StatusTooManyRequests
		body["error"], body["message"] = "slow_down", "Too many requests. Try again later."
	}
	if seconds > 0 && d.Applied != Challenge {
		r.Header["Retry-After"] = strconv.Itoa(seconds)
	}
	r.Body, _ = json.Marshal(body)
	return r
}
