package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand/v2"
	"net/http"
	"time"

	"pramaan/lab/paisabank"
)

type Label struct {
	RequestID string `json:"request_id"`
	Scenario  string `json:"scenario"`
	Kind      string `json:"kind"`
	Malicious bool   `json:"malicious"`
	Leaked    bool   `json:"leaked"`
}

type Response struct {
	Status int
	Body   map[string]any
}

func (r Response) List(key string) []map[string]any {
	items, _ := r.Body[key].([]any)
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

type call struct {
	at           time.Time
	method, path string
	header       http.Header
	body         []byte
	label        Label
	reads        bool
	answer       chan Response
}

type Actor struct {
	User      *paisabank.User
	Rand      *rand.Rand
	IP, Agent string

	scenario, kind string
	hostile, reads bool
	now            time.Time
	bearer, apiKey string
	calls          chan *call
}

func (a *Actor) Wait(d time.Duration) {
	a.now = a.now.Add(time.Duration(float64(d) * (0.8 + 0.4*a.Rand.Float64())))
}

func (a *Actor) Hostile(reads bool) { a.hostile, a.reads = true, reads }

func (a *Actor) Harmless() { a.hostile, a.reads = false, false }

func (a *Actor) Do(method, path string, body map[string]any) Response {
	h := http.Header{}
	h.Set("User-Agent", a.Agent)
	h.Set("X-Forwarded-For", a.IP)
	if a.bearer != "" {
		h.Set("Authorization", "Bearer "+a.bearer)
	}
	if a.apiKey != "" {
		h.Set("X-API-Key", a.apiKey)
	}
	var data []byte
	if body != nil {
		data, _ = json.Marshal(body)
		h.Set("Content-Type", "application/json")
	}
	c := &call{at: a.now, method: method, path: path, header: h, body: data, reads: a.reads,
		label:  Label{Scenario: a.scenario, Kind: a.kind, Malicious: a.hostile},
		answer: make(chan Response)}
	a.calls <- c
	return <-c.answer
}

func (a *Actor) Get(path string) Response { return a.Do("GET", path, nil) }

func (a *Actor) Login(version string) Response {
	r := a.TryLogin(version, a.User.Username, a.User.Password)
	a.bearer, _ = r.Body["token"].(string)
	return r
}

func (a *Actor) TryLogin(version, username, password string) Response {
	return a.Do("POST", "/"+version+"/auth/login", map[string]any{"username": username, "password": password})
}

type Script struct {
	Name, Kind string
	Start      time.Duration
	User       *paisabank.User
	IP, Agent  string
	Run        func(*Actor)
}

func Run(client *http.Client, baseURL string, start time.Time, seed uint64, scripts []Script) ([]Label, error) {
	next := make([]*call, len(scripts))
	actors := make([]*Actor, len(scripts))
	for i, s := range scripts {
		h := fnv.New64a()
		fmt.Fprintf(h, "%s/%d", s.Name, i)
		a := &Actor{User: s.User, Rand: rand.New(rand.NewPCG(seed, h.Sum64())), IP: s.IP, Agent: s.Agent,
			scenario: s.Name, kind: s.Kind, now: start.Add(s.Start), calls: make(chan *call)}
		actors[i] = a
		go func() {
			defer close(a.calls)
			s.Run(a)
		}()
		next[i] = <-a.calls
	}
	var labels []Label
	for {
		pick := -1
		for i, c := range next {
			if c != nil && (pick < 0 || c.at.Before(next[pick].at)) {
				pick = i
			}
		}
		if pick < 0 {
			return labels, nil
		}
		c := next[pick]
		c.label.RequestID = fmt.Sprintf("req-%06d", len(labels)+1)
		resp, err := send(client, baseURL, c)
		if err != nil {
			return nil, err
		}
		c.label.Leaked = c.label.Malicious && c.reads && resp.Status == http.StatusOK
		labels = append(labels, c.label)
		c.answer <- resp
		next[pick] = <-actors[pick].calls
	}
}

func send(client *http.Client, baseURL string, c *call) (Response, error) {
	req, err := http.NewRequest(c.method, baseURL+c.path, bytes.NewReader(c.body))
	if err != nil {
		return Response{}, err
	}
	req.Header = c.header
	req.Header.Set("X-Request-Id", c.label.RequestID)
	req.Header.Set("X-Lab-Time", c.at.UTC().Format(time.RFC3339Nano))
	res, err := client.Do(req)
	if err != nil {
		return Response{}, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return Response{}, err
	}
	out := Response{Status: res.StatusCode}
	_ = json.Unmarshal(data, &out.Body)
	return out, nil
}
