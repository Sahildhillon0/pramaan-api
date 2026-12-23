package guard

import (
	"fmt"
	"testing"

	"pramaan/lab/capture"
)

func (d *desk) customer(who, role, id string, accounts ...string) Decision {
	return d.send(&capture.Event{Method: "GET", Path: "/customers/{integer}", Source: "s-" + who, PathParams: []capture.Param{{Name: "2", Class: "integer", Value: id}},
		ResponseFields: []capture.Field{{Path: "customerId", Values: []string{id}}, {Path: "accountIds[]", Values: accounts}},
		Identity:       capture.Identity{ID: who, Role: role, Verified: true}})
}

func (d *desk) guess(who, role string, n int) (refused int) {
	for i := range n {
		if d.customer(who, role, fmt.Sprint("c", i+10), fmt.Sprint("acc", i+10)).Refused {
			refused++
		}
	}
	return refused
}

func TestGuessedIDsOnAnAPIWithoutHistory(t *testing.T) {
	d := newDesk(t, nil)
	if got := d.customer("owner1", "customer", "c1", "acc1"); got.Action != Observe {
		t.Fatalf("own page flagged: %+v", got)
	}
	if got := d.customer("owner1", "customer", "c10", "acc10"); got.Action != Alert || got.Refused || got.Kind != "object_access" {
		t.Fatalf("one wrong ID: %+v", got)
	}
	if n := d.guess("owner1", "customer", 12); n < 9 {
		t.Fatalf("only %d of 12 guesses refused", n)
	}
	if got := d.customer("owner1", "customer", "c1", "acc1"); got.Refused || got.Action != Observe {
		t.Fatalf("own page refused after the block: %+v", got)
	}
	if got := d.customer("owner2", "customer", "c2", "acc2"); got.Action != Observe {
		t.Fatalf("someone else was affected: %+v", got)
	}
}

func TestAnswersOfOthersOnlyAlertForStaffAndNewFeatures(t *testing.T) {
	d := newDesk(t, nil)
	d.g.model.StaffRoles = []string{"support"}
	if n := d.guess("sam", "support", 15); n != 0 {
		t.Fatalf("staff refused %d times", n)
	}
	d = newDesk(t, nil)
	for round := range 4 {
		for i := range 8 {
			if got := d.customer(fmt.Sprint("owner", i), "customer", fmt.Sprint("c", 10+i+round), fmt.Sprint("acc", 10+i+round)); round > 0 && got.Refused {
				t.Fatalf("a feature many people use was refused: %+v", got)
			}
		}
	}
}

func TestEchoedOwnDataProvesNothing(t *testing.T) {
	d := newDesk(t, nil)
	for i := range 6 {
		d.customer("owner1", "customer", fmt.Sprint("x", i), "acc1")
	}
	granted := 0
	for o, e := range d.g.people["owner1"].edges {
		if o.kind == "customer" && e.Kind == Granted {
			granted++
		}
	}
	if granted > 1 {
		t.Fatalf("%d records granted by an echo", granted)
	}
	refused := 0
	for i := range 6 {
		if d.customer("owner1", "customer", fmt.Sprint("y", i), "acc1", fmt.Sprint("acc", 20+i)).Refused {
			refused++
		}
	}
	if refused < 3 {
		t.Fatalf("an echo hid other people's data, %d refused", refused)
	}
}
