package capture

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pramaan/identity"
	"pramaan/lab/token"
	"pramaan/privacy"
)

var secret = []byte("test-signing-secret")

func newRecorder(t *testing.T, out io.Writer) *Recorder {
	t.Helper()
	p, err := privacy.New("k1", bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return &Recorder{Pseudonyms: p, Tokens: identity.Shared(secret), Host: "test.local", Out: out,
		Vocabulary: map[string]bool{"accounts": true, "me": true, "auth": true, "otp": true, "verify": true, "api": true, "user": true, "admin": true, "videos": true, "login-with-token": true, "devices": true, "register": true}}
}

func send(t *testing.T, rec *Recorder, method, path, body, bearer, response string) *httptest.ResponseRecorder {
	t.Helper()
	h := rec.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, _ := io.ReadAll(r.Body); string(got) != body {
			t.Errorf("application received %q, want %q", got, body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, response)
	}))
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func lastEvent(t *testing.T, out *bytes.Buffer) Event {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var e Event
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &e); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestNoRawValuesAreWritten(t *testing.T) {
	var out bytes.Buffer
	rec := newRecorder(t, &out)
	bearer := token.Issue(secret, token.Claims{Subject: "usr-abc", Role: "customer"})
	response := `{"id":"500100001001","pan":"ZZAPB1234C","person@example.com":1,"nested":[{"token":"tok-xyz-1"}]}`
	w := send(t, rec, "POST", "/v1/accounts/500100001001/Ravi?phone=9100012345", `{"password":"hunter2-secret","otp":"482913"}`, bearer, response)
	if w.Body.String() != response {
		t.Fatal("the response was changed")
	}
	for _, raw := range []string{"500100001001", "Ravi", "9100012345", "hunter2-secret", "482913", "ZZAPB1234C", "person@example.com", "tok-xyz-1", bearer, "usr-abc"} {
		if strings.Contains(out.String(), raw) {
			t.Errorf("raw value %q was written", raw)
		}
	}
	if e := lastEvent(t, &out); e.Path != "/v1/accounts/{integer}/{text}" || !e.Identity.Verified {
		t.Errorf("unexpected event: path %s, verified %v", e.Path, e.Identity.Verified)
	}
}

func TestSecretFieldsHaveNoPseudonym(t *testing.T) {
	var out bytes.Buffer
	rec := newRecorder(t, &out)
	send(t, rec, "POST", "/v2/auth/otp/verify", `{"phone":"9100012345","otp":"482913","tokenId":"a1"}`, "", `{}`)
	for _, f := range lastEvent(t, &out).RequestFields {
		if hasValue := len(f.Values) > 0; hasValue != (f.Path == "phone") {
			t.Errorf("field %s: has pseudonym = %v", f.Path, hasValue)
		}
	}
}

func TestSameObjectLinksAcrossRequests(t *testing.T) {
	var out bytes.Buffer
	rec := newRecorder(t, &out)
	send(t, rec, "GET", "/v2/me/accounts", "", "", `{"accounts":[{"id":"500100001001"}]}`)
	issued := lastEvent(t, &out).ResponseFields[0].Values[0]
	send(t, rec, "GET", "/v2/accounts/500100001001", "", "", `{}`)
	if used := lastEvent(t, &out).PathParams[0].Value; used != issued {
		t.Fatalf("response ID %s and path ID %s do not link", issued, used)
	}
}

func TestStepCategories(t *testing.T) {
	var out bytes.Buffer
	rec := newRecorder(t, &out)
	for _, c := range []struct{ id, want string }{{"1001", "first"}, {"1002", "+1"}, {"1002", "same"}, {"1010", "small"}, {"9999", "other"}} {
		send(t, rec, "GET", "/v1/accounts/"+c.id, "", "", `{}`)
		if got := lastEvent(t, &out).PathParams[0].Step; got != c.want {
			t.Errorf("%s: got %q, want %q", c.id, got, c.want)
		}
	}
}

func TestForgedTokenIsUnverified(t *testing.T) {
	var out bytes.Buffer
	rec := newRecorder(t, &out)
	send(t, rec, "GET", "/v2/me/accounts", "", token.Issue([]byte("wrong"), token.Claims{Subject: "usr-abc"}), `{}`)
	if id := lastEvent(t, &out).Identity; id.Verified || id.ID != "" || id.Kind != "unverified" {
		t.Fatalf("forged token accepted: %+v", id)
	}
}

func TestLargeBodiesPassThroughUnchanged(t *testing.T) {
	var out bytes.Buffer
	rec := newRecorder(t, &out)
	big := `{"note":"` + strings.Repeat("x", maxInspect+5000) + `"}`
	if w := send(t, rec, "POST", "/v2/devices/register", big, "", big); w.Body.String() != big {
		t.Fatal("large response was changed")
	}
	if !lastEvent(t, &out).Truncated {
		t.Fatal("event should be marked truncated")
	}
}

func TestVersionsStayReadable(t *testing.T) {
	var out bytes.Buffer
	rec := newRecorder(t, &out)
	for path, want := range map[string]string{
		"/api/auth/v4.0/user/login-with-token": "/api/auth/v4.0/user/login-with-token",
		"/api/v2/admin/videos/33":              "/api/v2/admin/videos/{integer}",
		"/api/v2.7.1":                          "/api/{text}",
	} {
		send(t, rec, "GET", path, "", "", `{}`)
		if got := lastEvent(t, &out).Path; got != want {
			t.Errorf("%s: got %s", path, got)
		}
	}
}

func TestUnknownWordsStayHiddenUntilManyCallersUseThem(t *testing.T) {
	var out, words bytes.Buffer
	rec := newRecorder(t, &out)
	rec.Words = &words
	visit := func(caller int, path string) {
		rec.Wrap(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), func() *http.Request {
			r := httptest.NewRequest("GET", path, nil)
			r.Header.Set("X-Forwarded-For", fmt.Sprintf("10.0.0.%d", caller))
			return r
		}())
	}
	for i := range 20 {
		visit(i%4, "/v2/people/ravikumar")
	}
	for i := range 5 {
		visit(i, "/v2/hidden-route")
	}
	if strings.Contains(out.String(), "ravikumar") || strings.Contains(words.String(), "ravikumar") {
		t.Error("a name used by few callers was written")
	}
	if !strings.Contains(words.String(), "hidden-route") {
		t.Error("a route used by many callers was not revealed")
	}
}

func TestSensitiveTypesAreCountedNotStored(t *testing.T) {
	var out bytes.Buffer
	rec := newRecorder(t, &out)
	send(t, rec, "GET", "/v2/accounts/500100001001", "", "", `{"rows":[{"pan":"ABCPE1234F"},{"pan":"none"}]}`)
	e := lastEvent(t, &out)
	if f := e.ResponseFields[0]; f.Count != 2 || f.Sensitive["pan"] != 1 {
		t.Errorf("unexpected field: %+v", f)
	}
	if e.PathParams[0].Sensitive != "account" {
		t.Errorf("unexpected path parameter: %+v", e.PathParams[0])
	}
}

func TestCutOffAndCompressedBodies(t *testing.T) {
	rec := newRecorder(t, io.Discard)
	full := `{"accounts":[{"id":"500100001001"},{"id":"500100001002"},{"id":"5001`
	e := rec.Begin(Request{Method: "GET", Path: "/v2/me/accounts", Header: http.Header{}})
	rec.End(e, 200, http.Header{"Content-Type": {"application/json"}}, []byte(full), 9999, false)
	if len(e.ResponseFields) != 1 || len(e.ResponseFields[0].Values) != 2 || !e.Truncated {
		t.Errorf("cut-off body: %+v truncated=%v", e.ResponseFields, e.Truncated)
	}
	var zipped bytes.Buffer
	z := gzip.NewWriter(&zipped)
	_, _ = z.Write([]byte(`{"accounts":[{"id":"500100001001"}]}`))
	_ = z.Close()
	rec.End(e, 200, http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}}, zipped.Bytes(), zipped.Len(), false)
	if len(e.ResponseFields) != 1 || e.ResponseFields[0].Path != "accounts[].id" {
		t.Errorf("compressed body: %+v", e.ResponseFields)
	}
}

func TestRenamedPathsAreTheSameAPI(t *testing.T) {
	for path, want := range map[string][2]string{
		"/mobile/v1/accounts/1002":   {"/v1/accounts/{integer}", "/mobile"},
		"//mobile//v1/accounts/1002": {"/v1/accounts/{integer}", "/mobile"},
		"/v1/accounts/1002":          {"/v1/accounts/{integer}", ""},
		"/bank/accounts/1002":        {"/v2/accounts/{integer}", "/bank/"},
	} {
		var out bytes.Buffer
		rec := newRecorder(t, &out)
		rec.Rewrites = []Rewrite{{Prefix: "/mobile", To: "/"}, {Prefix: "/bank/", To: "/v2"}}
		send(t, rec, "GET", path, "", "", `{}`)
		if e := lastEvent(t, &out); e.Path != want[0] || e.Via != want[1] {
			t.Errorf("%s became %q via %q", path, e.Path, e.Via)
		}
	}
	rec := newRecorder(t, io.Discard)
	rec.Rewrites = []Rewrite{{Prefix: "/mobile", To: "/"}}
	if path, via := rec.inward("/mobiles/7"); path != "/mobiles/7" || via != "" {
		t.Errorf("a longer word was renamed to %q", path)
	}
}

func TestHARFile(t *testing.T) {
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"ravi@example.com","role":"customer"}`))
	raw := "eyJhbGciOiJSUzI1NiJ9." + claims + ".c2lnbmF0dXJl"
	file := `{"log":{"entries":[{"startedDateTime":"2026-12-01T10:00:00.5+05:30",
	 "request":{"method":"get","url":"https://bank.example/v1/accounts/1002?view=full","headers":[{"name":"Authorization","value":"Bearer ` + raw + `"},{"name":"X-Forwarded-For","value":"10.0.0.7, 10.0.0.1"}]},
	 "response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"}],"content":{"size":40,"text":"{\"account\":\"1002\",\"pan\":\"ABCDE1234F\"}"}}},
	 {"request":{"method":"","url":"x"},"response":{"status":0}}]}}`
	var out bytes.Buffer
	p, _ := privacy.New("k1", bytes.Repeat([]byte{7}, 32))
	rec := &Recorder{Pseudonyms: p, Out: &out, Tokens: identity.Recorded{}}
	n, err := rec.HAR(strings.NewReader(file))
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	var e Event
	if err := json.Unmarshal(out.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
	if e.Time != "2026-12-01T04:30:00.5Z" || e.Method != "GET" || e.Host != "bank.example" || e.Status != 200 || !e.Identity.Verified || e.Identity.Role != "customer" || len(e.ResponseFields) == 0 {
		t.Fatalf("%+v", e)
	}
	for _, planted := range []string{raw, "ravi@example.com", "1002", "ABCDE1234F", "10.0.0.7"} {
		if strings.Contains(out.String(), planted) {
			t.Fatal("raw value written: ", planted)
		}
	}
}

func TestBadBearerDoesNotHideAKey(t *testing.T) {
	rec := newRecorder(t, io.Discard)
	rec.Partners = map[string]string{"partner-key": "settlement"}
	h := http.Header{}
	h.Set("Authorization", "Bearer junk")
	h.Set("X-API-Key", "partner-key")
	if who, _ := rec.identify(h); who.Kind != "partner" || !who.Verified {
		t.Errorf("%+v", who)
	}
	h = http.Header{}
	h.Set("Authorization", "bearer  "+token.Issue(secret, token.Claims{Subject: "ravi", Role: "customer"}))
	if who, _ := rec.identify(h); who.Kind != "user" || !who.Verified {
		t.Errorf("%+v", who)
	}
}
