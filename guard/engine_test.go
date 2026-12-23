package guard

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"testing"
	"time"

	"pramaan/lab/capture"
)

func TestNames(t *testing.T) {
	data, err := os.ReadFile("names.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Families [][2]string
		Nouns    [][3]string
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	for _, f := range file.Families {
		if got := Family(f[0]); got != f[1] {
			t.Errorf("Family(%s) = %s, want %s", f[0], got, f[1])
		}
	}
	for _, n := range file.Nouns {
		if got := FieldNoun(n[0], n[1]); got != n[2] {
			t.Errorf("FieldNoun(%s, %s) = %s, want %s", n[0], n[1], got, n[2])
		}
	}
}

func bank() Model {
	m := Model{Version: "test", Fields: map[string]string{"GET /v2/me/accounts accounts[].id": "self", "GET /v2/feed posts[].accountId": "shared"},
		Slots:  map[string]Slot{"GET /v*/accounts/{} p1": {0.95, 50}, "GET /v*/products/{} p1": {0, 50}},
		Routes: map[string]Route{"GET /v1/accounts/{}": {Label: "zombie"}}, Staff: map[string]int{"support GET /v*/accounts/{} p1": 10}}
	for i := 2; i < 200; i++ {
		m.Edges = append(m.Edges, Edge{Identity: fmt.Sprint("owner", i), Type: "account", Object: fmt.Sprint("acc", i), Kind: Owns, Confidence: 1, Source: "list"})
	}
	m.Edges = append(m.Edges, Edge{Identity: "ravi", Type: "account", Object: "acc1", Kind: Owns, Confidence: 1, Source: "list"})
	return m
}

var began = time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)

func open(who, role, version, kind, id, step string, at time.Duration) *capture.Event {
	return &capture.Event{RequestID: id, Time: began.Add(at).Format(time.RFC3339Nano), Method: "GET", Path: "/" + version + "/" + kind + "/{integer}", Status: 200,
		Identity: capture.Identity{ID: who, Role: role, Verified: true}, PathParams: []capture.Param{{Name: "3", Class: "integer", Value: id, Step: step}}}
}

func TestWorkedExample(t *testing.T) {
	g := New(bank())
	for i, want := range []struct {
		risk   float64
		action string
	}{{0, Observe}, {0.70, Alert}, {0.81, RateLimit}, {0.83, RateLimit}, {0.86, Block}} {
		step := "+1"
		if i == 0 {
			step = "first"
		}
		d := g.Decide(open("ravi", "customer", "v1", "accounts", fmt.Sprint("acc", i+1), step, time.Duration(i)*time.Second))
		if math.Abs(d.Risk-want.risk) > 0.0051 || d.Action != want.action || d.Applied != Observe {
			t.Errorf("request %d: risk %.3f %s applied %s, want %.2f %s", i+1, d.Risk, d.Action, d.Applied, want.risk, want.action)
		}
	}
}

func TestPublicObjectsAreFine(t *testing.T) {
	g := New(bank())
	for i := range 50 {
		if d := g.Decide(open("ravi", "customer", "v2", "products", fmt.Sprint("p", i), "+1", time.Duration(i)*time.Second)); d.Action != Observe {
			t.Fatalf("product %d: %s", i, d.Action)
		}
	}
}

func TestStaffAreComparedWithTheirRole(t *testing.T) {
	g := New(bank())
	flagged := 0
	for i := 2; i < 62; i++ {
		d := g.Decide(open("agent", "support", "v2", "accounts", fmt.Sprint("acc", i), "other", time.Duration(i)*time.Minute))
		if i < 22 && d.Action != Observe {
			t.Fatalf("normal support work flagged at record %d: %+v", i-1, d)
		}
		if d.Action != Observe {
			flagged++
		}
	}
	if flagged != 40 {
		t.Errorf("bulk access by staff flagged %d times, want 40", flagged)
	}
}

func TestRepeatedAttackTeachesNothing(t *testing.T) {
	g := New(bank())
	first := 0.0
	for i := range 100 {
		e := open("ravi", "customer", "v2", "accounts", "acc7", "same", time.Duration(i)*time.Minute)
		d := g.Decide(e)
		e.ResponseFields = []capture.Field{{Path: "id", Values: []string{"acc7"}}, {Path: "customerId", Values: []string{"c7"}}}
		g.Learn(e, d)
		if i == 0 {
			first = d.Risk
		}
		if d.Risk < first || d.Risk < alertAt {
			t.Fatalf("attempt %d: risk fell from %.3f to %.3f", i+1, first, d.Risk)
		}
	}
}

func TestSeeingAnIDIsNotOwningIt(t *testing.T) {
	g := New(bank())
	feed := &capture.Event{Time: began.Format(time.RFC3339Nano), Method: "GET", Path: "/v2/feed", Status: 200, Identity: capture.Identity{ID: "ravi", Verified: true},
		ResponseFields: []capture.Field{{Path: "posts[].accountId", Values: []string{"acc9"}}}}
	g.Learn(feed, g.Decide(feed))
	if d := g.Decide(open("ravi", "customer", "v2", "accounts", "acc9", "first", time.Minute)); d.Action != Alert || d.Signals[0].Name != "no_ownership" {
		t.Errorf("harvested ID: %+v", d)
	}
	mine := &capture.Event{Time: began.Format(time.RFC3339Nano), Method: "GET", Path: "/v2/me/accounts", Status: 200, Identity: capture.Identity{ID: "new", Verified: true},
		ResponseFields: []capture.Field{{Path: "accounts[].id", Values: []string{"acc900"}}}}
	g.Learn(mine, g.Decide(mine))
	if d := g.Decide(open("new", "customer", "v2", "accounts", "acc900", "first", time.Minute)); d.Risk != 0 {
		t.Errorf("own account flagged: %+v", d)
	}
}

func TestCutOffListIsNotProof(t *testing.T) {
	g := New(bank())
	list := &capture.Event{Time: began.Format(time.RFC3339Nano), Method: "GET", Path: "/v2/me/accounts", Status: 200, Truncated: true, Identity: capture.Identity{ID: "big", Verified: true},
		ResponseFields: []capture.Field{{Path: "accounts[].id", Values: []string{"acc901"}}}}
	g.Learn(list, g.Decide(list))
	if d := g.Decide(open("big", "customer", "v2", "accounts", "acc902", "first", time.Minute)); d.Action != Observe {
		t.Errorf("flagged with incomplete data: %+v", d)
	}
}

func TestUnverifiedUsersNeverOwn(t *testing.T) {
	g := New(bank())
	e := open("ravi", "customer", "v2", "accounts", "acc5", "first", 0)
	e.Identity.Verified = false
	g.Learn(e, g.Decide(e))
	if len(g.people["ravi"].edges) != 1 {
		t.Error("an unverified request changed ownership")
	}
}
