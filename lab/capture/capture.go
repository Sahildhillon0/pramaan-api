package capture

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"pramaan/lab/token"
	"pramaan/privacy"
)

const (
	maxInspect   = 1 << 20
	maxValues    = 200
	maxLastSteps = 10000
)

type Param struct {
	Name  string `json:"name"`
	Class string `json:"class"`
	Value string `json:"value,omitempty"`
	Step  string `json:"step,omitempty"`
}

type Field struct {
	Path   string   `json:"path"`
	Class  string   `json:"class"`
	Count  int      `json:"count"`
	Values []string `json:"values,omitempty"`
}

type Identity struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Role     string `json:"role,omitempty"`
	Verified bool   `json:"verified"`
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
}

type Recorder struct {
	Pseudonyms  *privacy.Pseudonymiser
	TokenSecret []byte
	Partners    map[string]string
	Host        string
	Out         io.Writer

	LeakForTest bool

	mu   sync.Mutex
	last map[string]uint64
	err  error
}

func (rec *Recorder) Err() error {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return rec.err
}

type tee struct {
	http.ResponseWriter
	status, size int
	body         bytes.Buffer
}

func (t *tee) WriteHeader(status int) {
	if t.status == 0 {
		t.status = status
	}
	t.ResponseWriter.WriteHeader(status)
}

func (t *tee) Write(p []byte) (int, error) {
	if t.status == 0 {
		t.status = http.StatusOK
	}
	t.size += len(p)
	if room := maxInspect - t.body.Len(); room > 0 {
		t.body.Write(p[:min(room, len(p))])
	}
	return t.ResponseWriter.Write(p)
}

func (rec *Recorder) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		head, _ := io.ReadAll(io.LimitReader(r.Body, maxInspect+1))
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(head), r.Body), r.Body}

		e := Event{
			RequestID: r.Header.Get("X-Request-Id"),
			Time:      r.Header.Get("X-Lab-Time"),
			Method:    r.Method,
			Host:      rec.Host,
			Client:    rec.Pseudonyms.Pseudonym(privacy.DomainClient, r.UserAgent()),
		}
		r.Header.Del("X-Lab-Time")
		source := r.Header.Get("X-Forwarded-For")
		if source == "" {
			source, _, _ = net.SplitHostPort(r.RemoteAddr)
		}
		e.Source = rec.Pseudonyms.Pseudonym(privacy.DomainSource, source)
		e.Identity, e.Auth = rec.identify(r)

		actor := e.Identity.ID
		if actor == "" {
			actor = e.Source
		}
		e.Path, e.PathParams = rec.template(actor, r.Method, r.URL.Path)
		if rec.LeakForTest {
			e.Path = r.URL.Path
		}
		e.Query = rec.query(r.URL.Query())
		e.RequestFields = rec.fields(head)

		t := &tee{ResponseWriter: w}
		next.ServeHTTP(t, r)

		e.Status, e.ResponseBytes = t.status, t.size
		e.ResponseFields = rec.fields(t.body.Bytes())
		e.Truncated = len(head) > maxInspect || t.size > maxInspect
		rec.write(e)
	})
}

func (rec *Recorder) write(e Event) {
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

func (rec *Recorder) identify(r *http.Request) (Identity, string) {
	if raw, ok := token.FromHeader(r.Header.Get("Authorization")); ok {
		c, err := token.Verify(rec.TokenSecret, raw)
		if err != nil {
			return Identity{Kind: "unverified"}, "bearer"
		}
		return Identity{ID: rec.Pseudonyms.Pseudonym(privacy.DomainIdentity, c.Subject), Kind: "user", Role: c.Role, Verified: true}, "bearer"
	}
	if key := r.Header.Get("X-API-Key"); key != "" {
		name, ok := rec.Partners[key]
		if !ok {
			return Identity{Kind: "unverified"}, "api_key"
		}
		return Identity{ID: rec.Pseudonyms.Pseudonym(privacy.DomainIdentity, name), Kind: "partner", Role: "partner", Verified: true}, "api_key"
	}
	return Identity{Kind: "anonymous"}, "none"
}

var (
	reInteger = regexp.MustCompile(`^\d+$`)
	reUUID    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reEmail   = regexp.MustCompile(`^[^@\s]+@[^@\s]+$`)
	reDate    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reToken   = regexp.MustCompile(`^[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*$`)
	reWord    = regexp.MustCompile(`^(?:v\d{1,2}(?:\.\d{1,2})?|[a-z][a-z_-]{0,39})$`)
	reKey     = regexp.MustCompile(`^[A-Za-z_][A-Za-z_-]{0,39}\d{0,2}$`)
)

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
		if s == "" || reWord.MatchString(s) {
			continue
		}
		c := class(s)
		params = append(params, Param{Name: strconv.Itoa(i), Class: c, Value: rec.Pseudonyms.Pseudonym(privacy.DomainObject, s)})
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

var secretNames = []string{"password", "passwd", "pin", "otp", "code", "token", "secret", "cvv"}

var linkNames = []string{"id", "username", "phone", "from", "to", "coupon"}

func linkable(name string) bool {
	lower := strings.ToLower(name)
	if slices.ContainsFunc(secretNames, func(s string) bool { return strings.Contains(lower, s) }) {
		return false
	}
	return slices.Contains(linkNames, lower) || strings.HasSuffix(name, "Id") ||
		strings.HasSuffix(name, "Ids") || strings.HasSuffix(name, "_id")
}

func (rec *Recorder) query(values url.Values) []Param {
	var out []Param
	for name, vs := range values {
		for _, v := range vs {
			p := Param{Name: cleanKey(name), Class: class(v)}
			if linkable(name) {
				p.Value = rec.Pseudonyms.Pseudonym(privacy.DomainObject, v)
			}
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b Param) int { return strings.Compare(a.Name+a.Value, b.Name+b.Value) })
	return out
}

func (rec *Recorder) fields(body []byte) []Field {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root any
	if len(body) == 0 || dec.Decode(&root) != nil {
		return nil
	}
	found := map[string]*Field{}
	rec.walk(root, "", "", found)
	out := make([]Field, 0, len(found))
	for _, f := range found {
		out = append(out, *f)
	}
	slices.SortFunc(out, func(a, b Field) int { return strings.Compare(a.Path, b.Path) })
	return out
}

func (rec *Recorder) walk(v any, path, name string, found map[string]*Field) {
	var kind, text string
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			rec.walk(x[k], strings.TrimPrefix(path+"."+cleanKey(k), "."), k, found)
		}
		return
	case []any:
		for _, item := range x {
			rec.walk(item, path+"[]", name, found)
		}
		return
	case string:
		kind, text = class(x), x
	case json.Number:
		kind, text = "number", x.String()
	case bool:
		kind = "boolean"
	default:
		kind = "null"
	}
	f := found[path]
	if f == nil {
		f = &Field{Path: path, Class: kind}
		found[path] = f
	}
	f.Count++
	if text != "" && linkable(name) && len(f.Values) < maxValues {
		f.Values = append(f.Values, rec.Pseudonyms.Pseudonym(privacy.DomainObject, text))
	}
}
