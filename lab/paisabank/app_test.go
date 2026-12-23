package paisabank

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"pramaan/lab/token"
)

var testSecret = []byte("test-signing-secret")

func get(app *App, u *User, path string) int {
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("Authorization", "Bearer "+token.Issue(testSecret, token.Claims{Subject: u.ID, Role: u.Role}))
	w := httptest.NewRecorder()
	app.Mux.ServeHTTP(w, r)
	return w.Code
}

func specRoutes(t *testing.T, path string) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(data, &spec); err != nil {
		t.Fatal(err)
	}
	routes := map[string]bool{}
	for p, methods := range spec.Paths {
		for m := range methods {
			routes[strings.ToUpper(m)+" "+p] = true
		}
	}
	return routes
}

func TestAnswersMatchApplicationAndSpec(t *testing.T) {
	data, err := os.ReadFile("../../eval/answers/apis.json")
	if err != nil {
		t.Fatal(err)
	}
	var answers struct {
		APIs []struct{ Method, Path, Label string } `json:"apis"`
	}
	if err := json.Unmarshal(data, &answers); err != nil {
		t.Fatal(err)
	}
	app := New(Seed(5, 1), testSecret)
	current := specRoutes(t, "specs/openapi.json")
	counts := map[string]int{}
	for _, a := range answers.APIs {
		counts[a.Label]++
		route := a.Method + " " + a.Path
		if _, pattern := app.Mux.Handler(httptest.NewRequest(a.Method, strings.ReplaceAll(a.Path, "{id}", "1"), nil)); pattern != route {
			t.Errorf("%s is served by %q", route, pattern)
		}
		if want := a.Label == "documented" || a.Label == "deprecated"; current[route] != want {
			t.Errorf("%s is labelled %s, but in the current spec = %v", route, a.Label, current[route])
		}
	}
	if counts["shadow"] < 5 || counts["zombie"] < 5 {
		t.Errorf("need at least five shadow and five zombie APIs, have %v", counts)
	}
}

func TestIntendedChecksAndFlaws(t *testing.T) {
	users := Seed(8, 1)
	app := New(users, testSecret)
	mallory, victim := users[6], users[7]
	for path, want := range map[string]int{
		"/v2/accounts/" + mallory.Accounts[0]:           http.StatusOK,
		"/v2/accounts/" + victim.Accounts[0]:            http.StatusForbidden,
		"/v2/statements/" + victim.Statements[0]:        http.StatusForbidden,
		"/v2/support/accounts/" + victim.Accounts[0]:    http.StatusForbidden,
		"/v1/accounts/" + victim.Accounts[0]:            http.StatusOK,
		"/v1/customers/" + victim.CustomerID:            http.StatusOK,
		"/v1/statements/" + victim.Statements[0]:        http.StatusOK,
		"/v2/profiles/" + victim.ProfileID + "/contact": http.StatusOK,
		"/v2/admin/users":                               http.StatusOK,
	} {
		if got := get(app, mallory, path); got != want {
			t.Errorf("%s: got %d, want %d", path, got, want)
		}
	}
}

func TestSeedIsRepeatableAndValid(t *testing.T) {
	a, b := Seed(20, 1), Seed(20, 1)
	for i := range a {
		if a[i].PAN != b[i].PAN || a[i].ProfileID != b[i].ProfileID {
			t.Fatal("seed is not repeatable")
		}
		if verhoeffSum(a[i].Aadhaar) != 0 || !strings.HasPrefix(a[i].Aadhaar, "9999") {
			t.Errorf("bad Aadhaar-like value at %d", i)
		}
	}
	if got := withVerhoeff("236"); got != "2363" {
		t.Errorf("Verhoeff check digit: got %s", got)
	}
	if got := withLuhn("411111111111111"); got != "4111111111111111" {
		t.Errorf("Luhn check digit: got %s", got)
	}
}
