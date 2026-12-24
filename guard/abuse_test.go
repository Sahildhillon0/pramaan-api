package guard

import (
	"fmt"
	"testing"
	"time"

	"pramaan/lab/capture"
)

const (
	checkout = "POST /cart/checkout"
	pay      = "POST /orders/{}/pay"
	confirm  = "POST /orders/{}/confirm"
	coupon   = "POST /coupon"
)

func shop() Model {
	return Model{Version: "test",
		Flows:     map[string]map[string]Step{checkout + " orderId": {confirm: {After: []string{pay}, Once: true}, coupon: {Once: true, Approved: true}}},
		FollowUps: map[string]FollowUp{"POST /otp/send": {"b:phone", "POST /otp/verify", "b:phone"}},
		Contracts: map[string]Contract{"GET /admin/users": {Roles: []string{"admin"}, Privileged: true},
			"GET /me": {Roles: []string{"customer"}, State: "active", Fields: []string{"name"}, Records: map[string]int{"items[].id": 5}}},
		Volumes:   map[string]map[string]Bounds{"GET /export": {"300": {Median: 1, Max: 2}}},
		Providers: map[string]Provider{"kyc GET /check/{}": {Requests: 50, Bytes: 100, Content: []string{"json"}, Status: []int{200}, Fields: map[string][]string{"level": {"number"}}}}}
}

type shopper struct {
	g   *Engine
	now time.Time
}

func (s *shopper) do(who, source, method, path string, status int, params []capture.Param, body, answer []capture.Field) Decision {
	s.now = s.now.Add(5 * time.Second)
	e := &capture.Event{Time: s.now.Format(time.RFC3339Nano), Method: method, Path: path, Source: source, Status: status, PathParams: params, RequestFields: body, ResponseFields: answer}
	if who != "" {
		e.Identity = capture.Identity{ID: who, Role: "customer", Verified: true}
	}
	return s.g.Finish(e, s.g.Decide(e))
}

func (s *shopper) order(who, id string) {
	s.do(who, who, "POST", "/cart/checkout", 201, nil, nil, []capture.Field{{Path: "orderId", Values: []string{id}}})
}

func (s *shopper) step(who, id, name string) Decision {
	return s.do(who, who, "POST", "/orders/{integer}/"+name, 200, []capture.Param{{Name: "2", Class: "integer", Value: id}}, nil, nil)
}

func newShopper() *shopper { return &shopper{New(shop()), began} }

func form(name, value string) []capture.Field {
	return []capture.Field{{Path: name, Values: []string{value}}, {Path: "password"}}
}

func TestSkippedPayment(t *testing.T) {
	s := newShopper()
	s.order("ann", "o1")
	if d := s.step("ann", "o1", "pay"); d.Action != Observe {
		t.Fatalf("payment flagged: %+v", d)
	}
	if d := s.step("ann", "o1", "confirm"); d.Action != Observe {
		t.Fatalf("normal order flagged: %+v", d)
	}
	for i := range 6 {
		id := fmt.Sprint("x", i)
		s.order("bob", id)
		if d := s.step("bob", id, "confirm"); d.Action != Alert || d.Kind != "flow_abuse" {
			t.Fatalf("skip %d: %s %s, an unreviewed rule must stop at alert", i+1, d.Action, d.Kind)
		}
	}
	if d := s.step("cat", "unknown", "confirm"); d.Action != Observe {
		t.Errorf("an order made before the guard started was flagged: %+v", d)
	}
}

func TestCouponStacking(t *testing.T) {
	s := newShopper()
	s.order("bob", "o1")
	var got []string
	for range 6 {
		got = append(got, s.do("bob", "bob", "POST", "/coupon", 200, nil, []capture.Field{{Path: "orderId", Values: []string{"o1"}}}, nil).Action)
	}
	if got[0] != Observe || got[1] != Alert || level(got[5]) < level(RateLimit) {
		t.Errorf("coupon actions %v", got)
	}
}

func TestReleaseNeverGoesAboveAlert(t *testing.T) {
	m := shop()
	m.Flows[checkout+" orderId"][confirm] = Step{After: []string{pay}, Approved: true}
	s := &shopper{New(m), began}
	marked := false
	for i := range 40 {
		who, id := fmt.Sprint("user", i%10), fmt.Sprint("o", i)
		s.order(who, id)
		d := s.step(who, id, "confirm")
		if level(d.Action) > level(Alert) {
			t.Fatalf("order %d: %s", i, d.Action)
		}
		marked = marked || d.Signals[len(d.Signals)-1].Name == "maybe_release"
	}
	if !marked {
		t.Error("the release was not recognised")
	}
}

func TestStuffingAndSharedOffice(t *testing.T) {
	s := newShopper()
	for i := range 40 {
		status := 200
		if i%6 == 0 {
			status = 401
		}
		if d := s.do("", "office", "POST", "/auth/login", status, nil, form("username", fmt.Sprint("staff", i)), nil); d.Action != Observe {
			t.Fatalf("office login %d flagged: %+v", i, d)
		}
	}
	var last Decision
	for i := range 15 {
		last = s.do("", "bad", "POST", "/auth/login", 401, nil, form("username", fmt.Sprint("u", i)), nil)
	}
	if last.Kind != "credential_stuffing" || level(last.Action) < level(RateLimit) {
		t.Errorf("stuffing: %+v", last)
	}
}

func TestGuessingOneAccount(t *testing.T) {
	s := newShopper()
	for i := range 3 {
		if d := s.do("", "home", "POST", "/auth/login", 401, nil, form("username", "slow-typer"), nil); d.Action != Observe {
			t.Fatalf("mistake %d flagged", i+1)
		}
	}
	s.do("", "home", "POST", "/auth/login", 200, nil, form("username", "slow-typer"), nil)
	var last Decision
	for i := range 12 {
		last = s.do("", fmt.Sprint("address", i), "POST", "/auth/login", 401, nil, form("username", "victim"), nil)
	}
	if last.Kind != "code_guessing" || last.Action != Block || last.Object != "victim" {
		t.Errorf("guessing: %+v", last)
	}
}

func TestOTPFlood(t *testing.T) {
	s := newShopper()
	send := func(source, phone string) Decision {
		return s.do("", source, "POST", "/otp/send", 202, nil, []capture.Field{{Path: "phone", Values: []string{phone}}}, nil)
	}
	for i := range 30 {
		phone := fmt.Sprint("p", i)
		if d := send("office", phone); d.Action != Observe {
			t.Fatalf("office user %d flagged: %+v", i, d)
		}
		s.do("", "office", "POST", "/otp/verify", 200, nil, []capture.Field{{Path: "phone", Values: []string{phone}}, {Path: "otp"}}, nil)
	}
	for range 8 {
		if d := send("impatient", "same"); d.Action != Observe {
			t.Fatal("asking again for one phone was flagged")
		}
	}
	var last Decision
	for i := range 15 {
		last = send("bad", fmt.Sprint("v", i))
	}
	if last.Kind != "flow_flood" || level(last.Action) < level(RateLimit) {
		t.Errorf("flood: %+v", last)
	}
}

func TestRoleVolumeAndExposure(t *testing.T) {
	s := newShopper()
	if d := s.do("ann", "a", "GET", "/admin/users", 200, nil, nil, nil); d.Kind != "role_abuse" || d.Action != Alert {
		t.Errorf("first admin call: %+v", d)
	}
	var d Decision
	for range 100 {
		d = s.do("ann", "a", "GET", "/export", 200, nil, nil, nil)
	}
	if d.Kind != "heavy_use" || level(d.Action) < level(Challenge) {
		t.Errorf("heavy use: %+v", d)
	}
	if d := s.do("bob", "b", "GET", "/me", 200, nil, nil, []capture.Field{{Path: "name", Count: 1}, {Path: "theme", Count: 1}}); d.Action != Observe {
		t.Errorf("a harmless new field was flagged: %+v", d)
	}
	leak := []capture.Field{{Path: "kyc.aadhaar", Count: 1, Sensitive: map[string]int{"aadhaar": 1}}}
	for range 5 {
		if d := s.do("bob", "b", "GET", "/me", 200, nil, nil, leak); d.Kind != "data_exposure" || d.Action != Alert {
			t.Errorf("exposure: %+v", d)
		}
	}
	if d := s.do("bob", "b", "GET", "/me", 200, nil, nil, []capture.Field{{Path: "items[].id", Count: 60}}); d.Kind != "data_exposure" {
		t.Errorf("bulk response: %+v", d)
	}
}

func TestProviderReplies(t *testing.T) {
	g := New(shop())
	for name, c := range map[string]struct {
		event capture.Event
		bad   bool
	}{
		"normal":    {capture.Event{ResponseFields: []capture.Field{{Path: "level", Class: "number"}}, ResponseBytes: 90}, false},
		"new field": {capture.Event{ResponseFields: []capture.Field{{Path: "note", Class: "text"}}, ResponseBytes: 120}, false},
		"script":    {capture.Event{ResponseFields: []capture.Field{{Path: "level", Class: "number", Active: true}}}, true},
		"type":      {capture.Event{ResponseFields: []capture.Field{{Path: "level", Class: "text"}}}, true},
		"redirect":  {capture.Event{Status: 302, Redirect: "other_host"}, true},
		"huge":      {capture.Event{ResponseBytes: 200000}, true},
	} {
		e := c.event
		e.Time, e.Method, e.Path, e.Host, e.Direction, e.Content = began.Format(time.RFC3339Nano), "GET", "/check/{integer}", "kyc", "outbound", "json"
		if e.Status == 0 {
			e.Status = 200
		}
		if d := g.Finish(&e, g.Decide(&e)); (d.Action != Observe) != c.bad {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

func TestFullMemoryStaysFast(t *testing.T) {
	m := newMemory()
	for i := range maxTrails {
		m.add(fmt.Sprint(i), hit{at: began})
	}
	start := time.Now()
	for range 2000 {
		m.sweep(began.Add(time.Second))
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("2000 sweeps took %v", took)
	}
	m.sweep(began.Add(25 * time.Hour))
	if len(m.trails) != 0 {
		t.Errorf("%d old trails kept", len(m.trails))
	}
}

func TestAttackSpreadOverManyAddresses(t *testing.T) {
	m := shop()
	m.Crowds = map[string]int{"tries POST /login": 1, "started POST /otp/send": 1}
	login := func(s *shopper, n int, source string, status int) Decision {
		return s.do("", source, "POST", "/login", status, nil, form("username", fmt.Sprintf("u%d", n)), nil)
	}
	s := &shopper{New(m), began}
	worst := Observe
	for n := range 40 {
		if d := login(s, n, fmt.Sprintf("ip%d", n), 401); level(d.Action) > level(worst) {
			worst = d.Action
		}
		if d := login(s, 100+n, fmt.Sprintf("home%d", n), 200); d.Action != Observe {
			t.Fatalf("a normal sign-in was flagged: %+v", d)
		}
	}
	if worst != Alert {
		t.Fatalf("an attack hidden in a busy hour: %s", worst)
	}
	s = &shopper{New(m), began}
	for n := range 40 {
		d := login(s, n, fmt.Sprintf("ip%d", n), 401)
		if n >= 25 && (d.Kind != "spread_attack" || d.Action != Alert) {
			t.Fatalf("attempt %d: %s %s", n, d.Kind, d.Action)
		}
	}
	s = &shopper{New(m), began}
	for n := range 40 {
		if d := login(s, n, "one", 401); d.Kind == "spread_attack" {
			t.Fatal("one busy address is not a spread attack")
		}
	}
	s = &shopper{New(m), began}
	var d Decision
	for n := range 40 {
		d = s.do("", fmt.Sprintf("ip%d", n), "POST", "/otp/send", 202, nil, []capture.Field{{Path: "phone", Values: []string{fmt.Sprintf("p%d", n)}}}, nil)
	}
	if d.Kind != "spread_attack" || d.Action != Alert {
		t.Fatalf("flood from many addresses: %s %s", d.Kind, d.Action)
	}
	s = &shopper{New(m), began}
	for n := range 60 {
		phone := []capture.Field{{Path: "phone", Values: []string{fmt.Sprintf("p%d", n)}}}
		if d := s.do("", fmt.Sprintf("ip%d", n), "POST", "/otp/send", 202, nil, phone, nil); d.Kind == "spread_attack" {
			t.Fatalf("a busy hour was flagged: %+v", d)
		}
		s.do("", fmt.Sprintf("ip%d", n), "POST", "/otp/verify", 200, nil, append(phone, capture.Field{Path: "otp"}), nil)
	}
}

func TestPartnerKeyFromANewAddress(t *testing.T) {
	const api = "GET /partner/settlements"
	setup := func() (*Enforcer, func(string, string, int) Decision) {
		m := shop()
		m.Keys = map[string]Key{"bank": {Requests: 24, Sources: []string{"office"}, Clients: []string{"job"}, Routes: []string{api}}}
		m.Volumes[api] = map[string]Bounds{"300": {Median: 1, Max: 1}}
		g, now := New(m), began
		f := NewEnforcer(g)
		return f, func(source, client string, seconds int) Decision {
			now = now.Add(time.Duration(seconds) * time.Second)
			e := &capture.Event{Time: now.Format(time.RFC3339Nano), Method: "GET", Path: "/partner/settlements", Source: source, Client: client, Status: 200,
				Identity: capture.Identity{ID: "bank", Kind: "partner", Role: "partner", Verified: true}}
			d, no := f.Apply(e, g.Decide(e))
			if no != nil {
				e.Refuse(no)
			}
			return g.Finish(e, d)
		}
	}
	set := func(f *Enforcer, p Policy) {
		if err := f.Set(Control{Policy: p}); err != nil {
			t.Fatal(err)
		}
	}
	f, call := setup()
	set(f, Policy{Version: 1, Enforce: []string{"*"}, PerMinute: 1})
	if d := call("office", "job", 1); d.Action != Observe {
		t.Fatalf("the partner was flagged: %+v", d)
	}
	if d := call("office", "job-2", 3600); d.Action != Observe {
		t.Fatalf("a new version at the usual address was flagged: %+v", d)
	}
	first := call("thief", "curl", 60)
	if first.Kind != "key_misuse" || first.Action != Alert || first.Refused {
		t.Fatalf("stolen key: %+v", first)
	}
	call("office", "job", 60)
	if d := call("thief", "curl", 60); d.Risk <= first.Risk || d.Action != Alert {
		t.Fatalf("two places at once should raise the risk only: %+v", d)
	}
	refused := 0
	for range 60 {
		if d := call("thief", "curl", 1); d.Refused {
			refused++
		}
	}
	if d := call("office", "job", 1); refused == 0 || d.Refused || d.Action != Observe {
		t.Fatalf("heavy use must be stopped at the thief's address only: %d refused, partner %+v", refused, d)
	}
	f, call = setup()
	set(f, Policy{Version: 1, Enforce: []string{api}, Strict: []string{api}})
	if d := call("thief", "job", 1); !d.Refused || d.Why != "strict" {
		t.Fatalf("strict mode let a new address in: %+v", d)
	}
	if d := call("office", "job-2", 1); d.Refused {
		t.Fatalf("strict mode refused the usual address: %+v", d)
	}
}

func TestOwnLoginDoesNotClearAnotherAccount(t *testing.T) {
	s := newShopper()
	both := append(form("username", "attacker"), form("id", "victim")...)
	var last Decision
	for i := range 12 {
		if i%3 == 2 {
			s.do("", "den", "POST", "/auth/login", 200, nil, both, nil)
		}
		last = s.do("", fmt.Sprint("address", i), "POST", "/auth/login", 401, nil, form("username", "victim"), nil)
	}
	if last.Kind != "code_guessing" || last.Action != Block {
		t.Errorf("guessing hidden by the attacker's own login: %+v", last)
	}
}

func TestHugeBodyIsCapped(t *testing.T) {
	s := newShopper()
	var body []capture.Field
	for i := range 5000 {
		body = append(body, form(fmt.Sprint("k", i), fmt.Sprint("v", i))...)
	}
	e := &capture.Event{Time: began.Format(time.RFC3339Nano), Method: "POST", Path: "/auth/login", RequestFields: body}
	if n := len(s.g.uses(e)); n > maxUses {
		t.Errorf("%d uses kept", n)
	}
}
