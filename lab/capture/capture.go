package capture

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"pramaan/identity"
	"pramaan/lab/token"
	"pramaan/privacy"
	"pramaan/sensitive"
)

const (
	maxInspect   = 1 << 20
	maxValues    = 200
	maxLastSteps = 10000
	maxWords     = 10000
	minCallers   = 5
	maxDepth     = 64
)

type Param struct {
	Name      string `json:"name"`
	Class     string `json:"class"`
	Value     string `json:"value,omitempty"`
	Step      string `json:"step,omitempty"`
	Sensitive string `json:"sensitive,omitempty"`
}

type Field struct {
	Path      string         `json:"path"`
	Class     string         `json:"class"`
	Count     int            `json:"count"`
	Values    []string       `json:"values,omitempty"`
	Sensitive map[string]int `json:"sensitive,omitempty"`
	Active    bool           `json:"active,omitempty"`
}

type Identity struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Role     string `json:"role,omitempty"`
	Verified bool   `json:"verified"`
	AuthTime int64  `json:"-"`
}

type Refusal struct {
	Status int
	Header map[string]string
	Body   []byte
}

type Event struct {
	RequestID      string   `json:"request_id"`
	Time           string   `json:"time"`
	Method         string   `json:"method"`
	Host           string   `json:"host"`
	Path           string   `json:"path"`
	PathParams     []Param  `json:"path_params,omitempty"`
	Query          []Param  `json:"query,omitempty"`
	Auth           string   `json:"auth"`
	Identity       Identity `json:"identity"`
	Source         string   `json:"source"`
	Client         string   `json:"client"`
	Status         int      `json:"status"`
	RequestFields  []Field  `json:"request_fields,omitempty"`
	ResponseFields []Field  `json:"response_fields,omitempty"`
	ResponseBytes  int      `json:"response_bytes"`
	Truncated      bool     `json:"truncated,omitempty"`
	Deprecated     bool     `json:"deprecated,omitempty"`
	Sunset         string   `json:"sunset,omitempty"`
	Direction      string   `json:"direction,omitempty"`
	Redirect       string   `json:"redirect,omitempty"`
	Content        string   `json:"content,omitempty"`
	Refused        bool     `json:"refused,omitempty"`
	Via            string   `json:"via,omitempty"`
	CutRequest     bool     `json:"-"`
}

func (e *Event) Refuse(r *Refusal) {
	e.Status, e.ResponseBytes, e.Refused = r.Status, len(r.Body), true
}

type Recorder struct {
	Pseudonyms *privacy.Pseudonymiser
	Tokens     identity.Verifier
	Judge      func(*Event) (*Refusal, func())
	Partners   map[string]string
	AnyKey     bool
	NoSource   int
	Host       string
	Out        io.Writer
	Vocabulary map[string]bool
	Words      io.Writer
	Rewrites   []Rewrite

	LeakForTest bool
	Outbound    bool

	mu      sync.Mutex
	callers map[string]map[string]bool
	last    map[string]uint64
	err     error
}

func (rec *Recorder) Err() error {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return rec.err
}

// holds the response back until the event is finished, unless it is too big
type tee struct {
	http.ResponseWriter
	status, size int
	body         bytes.Buffer
	sent         bool
}

func (t *tee) WriteHeader(status int) {
	if t.status == 0 {
		t.status = status
	}
}

func (t *tee) Write(p []byte) (int, error) {
	t.WriteHeader(http.StatusOK)
	t.size += len(p)
	if !t.sent && t.size <= maxInspect {
		return t.body.Write(p)
	}
	if err := t.release(); err != nil {
		return 0, err
	}
	return t.ResponseWriter.Write(p)
}

func (t *tee) release() error {
	if t.sent {
		return nil
	}
	t.sent = true
	t.WriteHeader(http.StatusOK)
	t.ResponseWriter.WriteHeader(t.status)
	_, err := t.ResponseWriter.Write(t.body.Bytes())
	return err
}

type Request struct {
	ID, Time, Method, Path, Host string
	Query                        url.Values
	Header                       http.Header
	Source                       string
	Body                         []byte
	Truncated                    bool
}

type Rewrite struct {
	Prefix string `json:"prefix"`
	To     string `json:"to"`
}

func LoadRewrites(path string) ([]Rewrite, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Rewrite
	return out, json.Unmarshal(data, &out)
}

// one API can have several public paths, all must be judged as the same API
func (rec *Recorder) inward(path string) (string, string) {
	single := path
	for len(rec.Rewrites) > 0 && strings.Contains(single, "//") {
		single = strings.ReplaceAll(single, "//", "/")
	}
	for _, r := range rec.Rewrites {
		prefix := strings.TrimSuffix(r.Prefix, "/")
		if rest, ok := strings.CutPrefix(single, prefix); ok && (rest == "" || rest[0] == '/') {
			return "/" + strings.TrimLeft(strings.TrimSuffix(r.To, "/")+rest, "/"), r.Prefix
		}
	}
	return path, ""
}

func (rec *Recorder) Begin(r Request) *Event {
	e := &Event{RequestID: r.ID, Time: r.Time, Method: r.Method, Host: r.Host,
		Client: rec.Pseudonyms.Pseudonym(privacy.DomainClient, r.Header.Get("User-Agent")),
		Source: rec.Pseudonyms.Pseudonym(privacy.DomainSource, r.Source), Truncated: r.Truncated, CutRequest: r.Truncated}
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if rec.Outbound {
		e.Source = rec.Pseudonyms.Pseudonym(privacy.DomainSource, r.Header.Get("User-Agent"))
		e.Direction, e.Identity, e.Auth = "outbound", Identity{Kind: "service"}, "none"
	} else {
		e.Identity, e.Auth = rec.identify(r.Header)
	}
	actor := e.Identity.ID
	if actor == "" {
		actor = e.Source
	}
	r.Path, e.Via = rec.inward(r.Path)
	e.Path, e.PathParams = rec.template(actor, r.Method, r.Path)
	if rec.LeakForTest {
		e.Path = r.Path
	}
	e.Query = rec.query(actor, r.Method+" "+e.Path, r.Query)
	e.RequestFields, _ = rec.fields(r.Body)
	return e
}

func (rec *Recorder) End(e *Event, status int, header http.Header, body []byte, size int, truncated bool) {
	e.Status, e.ResponseBytes = status, size
	e.Deprecated = header.Get("Deprecation") != ""
	if at, err := http.ParseTime(header.Get("Sunset")); err == nil {
		e.Sunset = at.UTC().Format(time.DateOnly)
	}
	if header.Get("Content-Encoding") == "gzip" {
		body = unzip(body)
	}
	if rec.Outbound {
		e.Redirect, e.Content = redirect(header.Get("Location"), e.Host), content(header)
	}
	if !IsJSON(header) {
		return
	}
	fields, complete := rec.fields(body)
	e.ResponseFields, e.Truncated = fields, e.Truncated || truncated || !complete
}

func redirect(location, host string) string {
	if location == "" {
		return ""
	}
	if u, err := url.Parse(location); err == nil && (u.Host == "" || u.Host == host) {
		return "same_host"
	}
	return "other_host"
}

func content(h http.Header) string {
	kind := strings.ToLower(h.Get("Content-Type"))
	for _, k := range []string{"json", "html", "javascript", "xml", "text"} {
		if strings.Contains(kind, k) {
			return k
		}
	}
	return "other"
}

var reActive = regexp.MustCompile(`(?i)<\s*(script|iframe|object|embed|svg)\b|\bjavascript:|\bon(error|load|click)\s*=`)

func IsJSON(h http.Header) bool {
	return strings.Contains(strings.ToLower(h.Get("Content-Type")), "json")
}

func unzip(body []byte) []byte {
	r, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil
	}
	plain, _ := io.ReadAll(io.LimitReader(r, maxInspect))
	return plain
}

func (rec *Recorder) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		head, _ := io.ReadAll(io.LimitReader(r.Body, maxInspect+1))
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(head), r.Body), r.Body}
		source := r.Header.Get("X-Forwarded-For")
		if source == "" {
			source, _, _ = net.SplitHostPort(r.RemoteAddr)
		}
		e := rec.Begin(Request{ID: r.Header.Get("X-Request-Id"), Time: r.Header.Get("X-Lab-Time"), Method: r.Method, Path: r.URL.Path,
			Host: rec.Host, Query: r.URL.Query(), Header: r.Header, Source: source, Body: head, Truncated: len(head) > maxInspect})
		done := func() {}
		if rec.Judge != nil {
			var no *Refusal
			if no, done = rec.Judge(e); no != nil {
				for k, v := range no.Header {
					w.Header().Set(k, v)
				}
				w.WriteHeader(no.Status)
				_, _ = w.Write(no.Body)
				e.Refuse(no)
				done()
				rec.Write(e)
				return
			}
		}
		t := &tee{ResponseWriter: w}
		next.ServeHTTP(t, r)
		rec.End(e, t.status, w.Header(), t.body.Bytes(), t.size, t.size > maxInspect)
		done()
		rec.Write(e)
		_ = t.release()
	})
}

func (rec *Recorder) Write(e *Event) {
	line, err := json.Marshal(e)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if err == nil {
		_, err = rec.Out.Write(append(line, '\n'))
	}
	if rec.err == nil {
		rec.err = err
	}
}

func (rec *Recorder) identify(h http.Header) (Identity, string) {
	raw, bearer := token.FromHeader(h.Get("Authorization"))
	if bearer && rec.Tokens != nil {
		if c, err := rec.Tokens.Verify(raw); err == nil {
			return Identity{ID: rec.Pseudonyms.Pseudonym(privacy.DomainIdentity, c.Subject), Kind: "user", Role: c.Role, Verified: true, AuthTime: c.AuthTime}, "bearer"
		}
	}
	if key := h.Get("X-API-Key"); key != "" {
		name, ok := rec.Partners[key]
		if !ok && rec.AnyKey && len(key) >= 16 {
			name, ok = "key:"+key, true
		}
		if !ok {
			return Identity{Kind: "unverified"}, "api_key"
		}
		return Identity{ID: rec.Pseudonyms.Pseudonym(privacy.DomainIdentity, name), Kind: "partner", Role: "partner", Verified: true}, "api_key"
	}
	if bearer {
		return Identity{Kind: "unverified"}, "bearer"
	}
	return Identity{Kind: "anonymous"}, "none"
}

var (
	reInteger = regexp.MustCompile(`^\d+$`)
	reUUID    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reLabID   = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	reEmail   = regexp.MustCompile(`^[^@\s]+@[^@\s]+$`)
	reDate    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reToken   = regexp.MustCompile(`^[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*$`)
	reWord    = regexp.MustCompile(`^[a-z][a-z_-]{0,39}$`)
	reVersion = regexp.MustCompile(`^v\d{1,2}(\.\d{1,2})?$`)
	reKey     = regexp.MustCompile(`^[A-Za-z_][A-Za-z_-]{0,39}\d{0,2}$`)
)

// clients can put anything in X-Request-Id, so only a UUID is kept as it is
func (rec *Recorder) SafeID(id string, lab bool) string {
	if reUUID.MatchString(id) || (lab && reLabID.MatchString(id)) {
		return id
	}
	return "req-" + rec.Pseudonyms.Pseudonym(privacy.DomainSource, id)
}

func class(s string) string {
	switch {
	case reInteger.MatchString(s):
		return "integer"
	case reUUID.MatchString(s):
		return "uuid"
	case reEmail.MatchString(s):
		return "email"
	case reDate.MatchString(s):
		return "date"
	case len(s) >= 12 && reToken.MatchString(s):
		return "token"
	default:
		return "text"
	}
}

func (rec *Recorder) template(actor, method, path string) (string, []Param) {
	segments := strings.Split(path, "/")
	var params []Param
	var raw []string
	for i, s := range segments {
		if s == "" || reVersion.MatchString(s) || rec.Vocabulary[s] {
			continue
		}
		c := class(s)
		p := Param{Name: strconv.Itoa(i), Value: rec.Pseudonyms.Pseudonym(privacy.DomainObject, s)}
		if reWord.MatchString(s) {
			c = "word"
			rec.reveal(actor, s, p.Value)
		} else {
			p.Sensitive = sensitive.Detect(before(segments, i), s)
		}
		p.Class = c
		params = append(params, p)
		raw = append(raw, s)
		segments[i] = "{" + c + "}"
	}
	result := strings.Join(segments, "/")
	for i := range params {
		if params[i].Class == "integer" {
			params[i].Step = rec.step(actor+" "+method+" "+result+" "+params[i].Name, raw[i])
		}
	}
	return result, params
}

func before(segments []string, i int) string {
	if i == 0 {
		return ""
	}
	return segments[i-1]
}

// a word many callers use is a route, a word few use may be a name
func (rec *Recorder) reveal(actor, word, pseudonym string) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.callers == nil {
		rec.callers = map[string]map[string]bool{}
	}
	seen := rec.callers[word]
	if seen == nil {
		if len(rec.callers) >= maxWords {
			return
		}
		seen = map[string]bool{}
		rec.callers[word] = seen
	}
	if len(seen) >= minCallers || seen[actor] {
		return
	}
	seen[actor] = true
	if len(seen) == minCallers && rec.Words != nil {
		line, _ := json.Marshal(map[string]string{"value": pseudonym, "word": word})
		if _, err := rec.Words.Write(append(line, '\n')); rec.err == nil {
			rec.err = err
		}
	}
}

func LoadVocabulary(path string) (map[string]bool, error) {
	known := map[string]bool{}
	if path == "" {
		return known, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var words []string
	if err := json.Unmarshal(data, &words); err != nil {
		return nil, err
	}
	for _, w := range words {
		known[w] = true
	}
	return known, nil
}

func (rec *Recorder) step(key, value string) string {
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return ""
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.last == nil || len(rec.last) >= maxLastSteps {
		rec.last = map[string]uint64{}
	}
	previous, seen := rec.last[key]
	rec.last[key] = n
	switch {
	case !seen:
		return "first"
	case n == previous:
		return "same"
	case n == previous+1:
		return "+1"
	case max(n, previous)-min(n, previous) <= 100:
		return "small"
	default:
		return "other"
	}
}

func cleanKey(k string) string {
	if reKey.MatchString(k) {
		return k
	}
	return "{key}"
}

var secretNames = []string{"password", "passwd", "pin", "otp", "code", "token", "secret", "cvv", "key"}

var linkNames = []string{"id", "username", "phone", "from", "to", "coupon"}

func IsSecret(field string) bool {
	parts := strings.Split(strings.ToLower(field), ".")
	return slices.ContainsFunc(secretNames, func(s string) bool { return strings.Contains(parts[len(parts)-1], s) })
}

func linkable(name, class, value string) bool {
	lower := strings.ToLower(name)
	if slices.ContainsFunc(secretNames, func(s string) bool { return strings.Contains(lower, s) }) {
		return false
	}
	return class == "uuid" || (class == "token" && len(value) <= 24) || slices.Contains(linkNames, lower) ||
		strings.HasSuffix(name, "Id") || strings.HasSuffix(name, "Ids") || strings.HasSuffix(name, "_id")
}

func (rec *Recorder) query(actor, route string, values url.Values) []Param {
	var out []Param
	for name, vs := range values {
		for _, v := range vs {
			p := Param{Name: cleanKey(name), Class: class(v), Sensitive: sensitive.Detect(name, v)}
			if linkable(name, p.Class, v) {
				p.Value = rec.Pseudonyms.Pseudonym(privacy.DomainObject, v)
				if p.Class == "integer" {
					p.Step = rec.step(actor+" "+route+" "+name, v)
				}
			}
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b Param) int { return strings.Compare(a.Name+a.Value, b.Name+b.Value) })
	return out
}

func (rec *Recorder) fields(body []byte) ([]Field, bool) {
	if len(body) == 0 {
		return nil, true
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	found := map[string]*Field{}
	complete := rec.walk(dec, "", "", found, 0)
	out := make([]Field, 0, len(found))
	for _, f := range found {
		out = append(out, *f)
	}
	slices.SortFunc(out, func(a, b Field) int { return strings.Compare(a.Path, b.Path) })
	return out, complete
}

// reads token by token so a cut-off body still gives what came before the cut
func (rec *Recorder) walk(dec *json.Decoder, path, name string, found map[string]*Field, depth int) bool {
	t, err := dec.Token()
	if err != nil || depth > maxDepth {
		return false
	}
	switch x := t.(type) {
	case json.Delim:
		for dec.More() {
			child, childName := path+"[]", name
			if x == '{' {
				key, err := dec.Token()
				k, ok := key.(string)
				if err != nil || !ok {
					return false
				}
				child, childName = strings.TrimPrefix(path+"."+cleanKey(k), "."), k
			}
			if !rec.walk(dec, child, childName, found, depth+1) {
				return false
			}
		}
		_, err := dec.Token()
		return err == nil
	case string:
		rec.leaf(path, name, class(x), x, found)
	case json.Number:
		rec.leaf(path, name, "number", x.String(), found)
	case bool:
		rec.leaf(path, name, "boolean", "", found)
	default:
		rec.leaf(path, name, "null", "", found)
	}
	return true
}

func (rec *Recorder) leaf(path, name, kind, text string, found map[string]*Field) {
	f := found[path]
	if f == nil {
		f = &Field{Path: path, Class: kind}
		found[path] = f
	}
	f.Count++
	f.Active = f.Active || reActive.MatchString(text)
	if hit := sensitive.Detect(path, text); hit != "" {
		if f.Sensitive == nil {
			f.Sensitive = map[string]int{}
		}
		f.Sensitive[hit]++
	}
	if text != "" && linkable(name, kind, text) && len(f.Values) < maxValues {
		f.Values = append(f.Values, rec.Pseudonyms.Pseudonym(privacy.DomainObject, text))
	}
}
