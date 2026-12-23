package guard

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"pramaan/lab/capture"
)

const accounts = "GET /accounts/{}"

type desk struct {
	t   *testing.T
	g   *Engine
	f   *Enforcer
	now time.Time
}

func newDesk(t *testing.T, change func(*Control)) *desk {
	m := shop()
	m.Slots = map[string]Slot{accounts + " p1": {Privacy: 1, Identities: 20}}
	m.Routes = map[string]Route{accounts: {Label: "zombie"}}
	m.Volumes = nil
	for i := range 40 {
		m.Edges = append(m.Edges, Edge{Identity: fmt.Sprint("owner", i), Type: "account", Object: fmt.Sprint("acc", i), Kind: Owns, Confidence: 1})
	}
	d := &desk{t: t, g: New(m), now: began}
	d.f = NewEnforcer(d.g)
	d.set(change)
	return d
}

func (d *desk) set(change func(*Control)) {
	d.t.Helper()
	c := Control{Policy: Policy{Version: 1, Enforce: []string{"*"}, StepUp: "/step-up", PerMinute: 1}}
	if change != nil {
		change(&c)
	}
	if err := d.f.Set(c); err != nil {
		d.t.Fatal(err)
	}
}

func (d *desk) send(e *capture.Event) Decision {
	d.now = d.now.Add(5 * time.Second)
	e.Time = d.now.Format(time.RFC3339Nano)
	if e.Status == 0 {
		e.Status = 200
	}
	got, no := d.f.Apply(e, d.g.Decide(e))
	if (no != nil) != got.Refused {
		d.t.Fatalf("log and answer differ: %+v", got)
	}
	if no != nil {
		e.Refuse(no)
	}
	return d.g.Finish(e, got)
}

func (d *desk) open(who, account string) Decision {
	return d.send(&capture.Event{Method: "GET", Path: "/accounts/{integer}", Source: "s-" + who, PathParams: []capture.Param{{Name: "2", Class: "integer", Value: account}},
		Identity: capture.Identity{ID: who, Role: "customer", Verified: true}})
}

func (d *desk) attack(who string, n int) (last Decision) {
	for i := range n {
		last = d.open(who, fmt.Sprint("acc", i+10))
	}
	return last
}

func (d *desk) login(source, name string, status int) Decision {
	return d.send(&capture.Event{Method: "POST", Path: "/auth/login", Source: source, Status: status, RequestFields: form("username", name)})
}

func TestOnlyTheAttackerIsBlocked(t *testing.T) {
	d := newDesk(t, nil)
	if got := d.open("owner1", "acc10"); got.Refused || got.Applied != Alert {
		t.Fatalf("one odd request was refused: %+v", got)
	}
	got := d.attack("owner1", 9)
	if got.Applied != Block || !got.Refused || got.Status != http.StatusForbidden {
		t.Fatalf("attacker not blocked: %+v", got)
	}
	if got := d.open("owner1", "acc1"); got.Refused {
		t.Errorf("the attacker lost access to their own account: %+v", got)
	}
	if got := d.open("owner2", "acc2"); got.Refused {
		t.Errorf("another user on the same route was refused: %+v", got)
	}
	if got := d.send(&capture.Event{Method: "GET", Path: "/me", Identity: capture.Identity{ID: "owner1", Role: "customer", Verified: true}}); got.Refused {
		t.Errorf("the attacker was refused on another route: %+v", got)
	}
}

func TestObserveModeNeverRefuses(t *testing.T) {
	for name, change := range map[string]func(*Control){"no route enforced": func(c *Control) { c.Policy.Enforce = nil }, "other route": func(c *Control) { c.Policy.Enforce = []string{"GET /x"} }, "kill switch": func(c *Control) {
		c.Kill = true
		c.Overrides = []Override{{ID: "o", Effect: Block, Scope: Scope{Route: accounts}, Expires: began.Add(time.Hour)}}
	}} {
		if got := newDesk(t, change).attack("owner1", 9); got.Refused || got.Applied != Observe || got.Action != Block {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestActionsExpireAndGrow(t *testing.T) {
	d := newDesk(t, func(c *Control) { c.Policy.Seconds = map[string]int{Block: 60} })
	first := d.attack("owner1", 9)
	a := d.f.actions[Scope{Identity: "owner1", Route: accounts, Unowned: true}]
	if a == nil || a.Expires.Sub(d.now) > time.Minute {
		t.Fatalf("action %+v", a)
	}
	end := a.Expires
	if got := d.open("owner1", "acc20"); got.ActionID != first.ActionID {
		t.Error("a second action was made while the first was active")
	}
	if a := d.f.actions[Scope{Identity: "owner1", Route: accounts, Unowned: true}]; !a.Expires.Equal(end) {
		t.Error("the expiry moved without a reason")
	}
	d.now = end
	again := d.open("owner1", "acc21")
	if b := d.f.actions[Scope{Identity: "owner1", Route: accounts, Unowned: true}]; again.ActionID == first.ActionID || b.Repeat != 1 || b.Expires.Sub(b.Created) != 2*time.Minute {
		t.Errorf("the second action did not double: %+v", b)
	}
	d.f.Set(Control{Policy: Policy{Enforce: []string{"*"}, Seconds: map[string]int{Block: 80000}}})
	d.now = d.now.Add(3 * time.Minute)
	d.open("owner1", "acc22")
	if b := d.f.actions[Scope{Identity: "owner1", Route: accounts, Unowned: true}]; b.Expires.Sub(b.Created) > maxAction {
		t.Errorf("longer than a day: %v", b.Expires.Sub(b.Created))
	}
	d.now = d.now.Add(49 * time.Hour)
	if got := d.open("owner1", "acc11"); got.Refused {
		t.Errorf("still refused after the expiry: %+v", got)
	}
}

func TestPeopleOverruleTheSystem(t *testing.T) {
	d := newDesk(t, nil)
	blocked := d.attack("owner1", 9)
	mine := Scope{Identity: "owner1", Route: accounts}
	allow := Override{ID: "o1", Effect: Allow, Scope: mine, Created: d.now, Expires: d.now.Add(time.Minute)}
	d.set(func(c *Control) { c.Overrides = []Override{allow} })
	if got := d.open("owner1", "acc30"); got.Refused || got.Why != "override" {
		t.Errorf("allowed by a person, still refused: %+v", got)
	}
	d.now = d.now.Add(time.Minute)
	if got := d.open("owner1", "acc31"); !got.Refused {
		t.Errorf("an exception outlived its expiry: %+v", got)
	}
	d.set(func(c *Control) { c.Cancelled = []string{blocked.ActionID} })
	if d.f.Active(d.now) != 0 {
		t.Error("a cancelled action is still active")
	}
	d.set(func(c *Control) {
		c.Overrides = []Override{{ID: "o2", Effect: Block, Scope: Scope{Identity: "owner5"}, Created: d.now, Expires: d.now.Add(time.Hour)}}
	})
	if got := d.open("owner5", "acc5"); !got.Refused || got.ActionID != "o2" {
		t.Errorf("a restriction set by a person did nothing: %+v", got)
	}
}

func TestStepUp(t *testing.T) {
	d := newDesk(t, func(c *Control) { c.Policy.StepUp = "/step-up" })
	d.f.actions[Scope{Identity: "owner1", Route: accounts, Unowned: true}] = &Action{ID: "a", Level: Challenge, Scope: Scope{Identity: "owner1", Route: accounts, Unowned: true}, Created: began, Expires: began.Add(time.Hour)}
	if got := d.open("owner1", "acc10"); got.Status != http.StatusUnauthorized {
		t.Errorf("no challenge: %+v", got)
	}
	e := &capture.Event{Method: "GET", Path: "/accounts/{integer}", PathParams: []capture.Param{{Name: "2", Class: "integer", Value: "acc10"}},
		Identity: capture.Identity{ID: "owner1", Role: "customer", Verified: true, AuthTime: began.Unix() + 1}}
	if got := d.send(e); got.Refused || got.Why != "step_up_done" {
		t.Errorf("the challenge was passed but the request was refused: %+v", got)
	}
	d.set(func(c *Control) { c.Policy.StepUp = "" })
	for i := range 6 {
		if got := d.open("owner3", fmt.Sprint("acc", 10+i)); got.Applied == Challenge {
			t.Errorf("challenge sent to an app that has none: %+v", got)
		}
	}
}

func TestStrictRouteRefusesTheFirstRequest(t *testing.T) {
	d := newDesk(t, func(c *Control) { c.Policy.Strict = []string{accounts} })
	if got := d.open("owner1", "acc9"); !got.Refused || got.Why != "strict" || d.f.Active(d.now) != 0 {
		t.Errorf("strict: %+v", got)
	}
	if got := d.open("owner1", "acc1"); got.Refused {
		t.Errorf("own account refused: %+v", got)
	}
	if got := d.open("owner1", "never-seen"); got.Refused {
		t.Errorf("a record with no known owner was refused: %+v", got)
	}
}

func TestNoNewBlocksWithoutTheSharedStore(t *testing.T) {
	d := newDesk(t, nil)
	d.attack("owner1", 9)
	d.f.Degraded(true)
	if got := d.open("owner1", "acc30"); got.Applied != Block {
		t.Errorf("an active block was dropped: %+v", got)
	}
	if got := d.attack("owner2", 9); got.Applied != RateLimit {
		t.Errorf("a new block was made: %+v", got)
	}
}

func TestSignInScopes(t *testing.T) {
	d := newDesk(t, nil)
	var last Decision
	for i := range 15 {
		last = d.login("bad", fmt.Sprint("u", i), 401)
	}
	if !last.Refused {
		t.Errorf("stuffing not slowed: %+v", last)
	}
	if got := d.login("home", "u3", 200); got.Refused {
		t.Errorf("another address was refused: %+v", got)
	}
	for i := range 12 {
		last = d.login(fmt.Sprint("bot", i), "victim", 401)
	}
	if last.Applied != RateLimit {
		t.Errorf("many addresses, one account: %+v", last)
	}
	d.now = d.now.Add(time.Minute)
	if got := d.login("victim-home", "victim", 200); got.Refused {
		t.Errorf("the real owner is locked out: %+v", got)
	}
}

func TestRefusedRequestsTeachNothing(t *testing.T) {
	d := newDesk(t, func(c *Control) {
		c.Overrides = []Override{{ID: "o", Effect: Block, Scope: Scope{Source: "home"}, Expires: began.Add(time.Hour)}}
	})
	for range 10 {
		d.login("home", "ann", 401)
	}
	if n := len(d.g.memory.trails); n != 0 {
		t.Errorf("refused sign-ins were counted as wrong passwords: %d", n)
	}
}

func TestBadPolicies(t *testing.T) {
	later := began.Add(time.Hour)
	for name, c := range map[string]Control{
		"duration":        {Policy: Policy{Seconds: map[string]int{Block: 90000}}},
		"level":           {Policy: Policy{Seconds: map[string]int{"alert": 5}}},
		"no expiry":       {Overrides: []Override{{Effect: Allow, Scope: Scope{Route: "x"}}}},
		"covers everyone": {Overrides: []Override{{Effect: Block, Expires: later}}},
		"effect":          {Overrides: []Override{{Effect: "observe", Scope: Scope{Route: "x"}, Expires: later}}},
	} {
		if c.Check() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSwapKeepsWhatWasLearnedLive(t *testing.T) {
	d := newDesk(t, nil)
	m := shop()
	m.Version, m.Fields = "next", map[string]string{"GET /me accounts[].id": "self"}
	d.g.Swap(m)
	d.send(&capture.Event{Method: "GET", Path: "/me", Identity: capture.Identity{ID: "ann", Role: "customer", Verified: true}, ResponseFields: []capture.Field{{Path: "accounts[].id", Values: []string{"live1"}}}})
	d.g.Swap(shop())
	p := d.g.person("ann")
	if p.edges[object{"account", "live1"}].Kind != Owns || len(d.g.person("owner1").edges) != 0 || len(d.g.owners) != 1 {
		t.Errorf("edges after swap: %+v", p.edges)
	}
}

func TestRestoreRemembersTheAttack(t *testing.T) {
	var past []*capture.Event
	d := newDesk(t, func(c *Control) { c.Policy.Enforce = nil })
	for i := range 6 {
		e := &capture.Event{Method: "GET", Path: "/accounts/{integer}", PathParams: []capture.Param{{Name: "2", Class: "integer", Value: fmt.Sprint("acc", i+10)}},
			Identity: capture.Identity{ID: "owner1", Role: "customer", Verified: true}}
		d.send(e)
		past = append(past, e)
	}
	fresh := newDesk(t, nil)
	fresh.g.Restore(past)
	fresh.now = d.now
	if got := fresh.open("owner1", "acc20"); got.Applied != Block {
		t.Errorf("forgot the attack after a restart: %+v", got)
	}
}

func TestPolicyDecidesWhichRulesAreApproved(t *testing.T) {
	worst := func(people int, approved, noRelease []string) string {
		s, top := newShopper(), Observe
		s.g.Tune(approved, noRelease)
		for i := range 40 {
			who, id := fmt.Sprint("user", i%people), fmt.Sprint("o", i)
			s.order(who, id)
			if d := s.step(who, id, "confirm"); level(d.Action) > level(top) {
				top = d.Action
			}
		}
		return top
	}
	if got := worst(1, nil, nil); got != Alert {
		t.Errorf("not approved: %s", got)
	}
	if got := worst(1, []string{confirm}, nil); level(got) < level(RateLimit) {
		t.Errorf("approved: %s", got)
	}
	if got := worst(10, []string{confirm}, nil); got != Alert {
		t.Errorf("possible release: %s", got)
	}
	if got := worst(10, []string{confirm}, []string{confirm}); level(got) < level(RateLimit) {
		t.Errorf("a person said it is not a release: %s", got)
	}
}

func TestFullTableIsNotRescannedForEveryRequest(t *testing.T) {
	d := newDesk(t, nil)
	for i := range maxHeld {
		d.f.actions[Scope{Identity: fmt.Sprint("x", i)}] = &Action{Level: Block, Created: began, Expires: began.Add(time.Hour)}
	}
	d.f.sweep(began)
	first := d.f.next
	d.f.sweep(began.Add(time.Millisecond))
	if d.f.next != first || !first.After(began) {
		t.Error("the table was scanned twice in the same moment")
	}
	d.f.sweep(began.Add(2 * time.Hour))
	if len(d.f.actions) != 0 {
		t.Errorf("%d expired actions stayed", len(d.f.actions))
	}
}
