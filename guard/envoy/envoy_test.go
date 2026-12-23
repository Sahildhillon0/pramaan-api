package envoy

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
	"time"

	"pramaan/guard"
	"pramaan/lab/capture"
	"pramaan/privacy"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	mode "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	proc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

func start(t *testing.T, queue int) (*Server, *bytes.Buffer) {
	t.Helper()
	p, err := privacy.New("k1", bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var events, decisions bytes.Buffer
	buffered := bufio.NewWriter(&events)
	recorder := &capture.Recorder{Pseudonyms: p, Out: buffered}
	return &Server{In: Lane{recorder, NewLog(queue, recorder, &decisions, buffered.Flush)}, Engine: guard.New(guard.Model{Version: "test"})}, &decisions
}

func head(end bool, pairs ...string) *proc.HttpHeaders {
	h := &core.HeaderMap{}
	for i := 0; i < len(pairs); i += 2 {
		h.Headers = append(h.Headers, &core.HeaderValue{Key: pairs[i], RawValue: []byte(pairs[i+1])})
	}
	return &proc.HttpHeaders{Headers: h, EndOfStream: end}
}

func TestExchange(t *testing.T) {
	s, decisions := start(t, 10)
	x := &exchange{s: s, lane: s.In}
	out := x.handle(&proc.ProcessingRequest{Request: &proc.ProcessingRequest_RequestHeaders{RequestHeaders: head(false,
		":method", "POST", ":path", "/v2/transfers?note=x", ":authority", "bank", "x-request-id", "r1", "content-type", "application/json", "x-forwarded-for", "10.0.0.1, 10.0.0.2")}})
	if out.ModeOverride.GetRequestBodyMode() != mode.ProcessingMode_BUFFERED_PARTIAL {
		t.Fatal("a JSON request body was not asked for")
	}
	if x.request.Source != "10.0.0.2" {
		t.Errorf("source %q, a client can fake every hop but the last", x.request.Source)
	}
	x.handle(&proc.ProcessingRequest{Request: &proc.ProcessingRequest_RequestBody{RequestBody: &proc.HttpBody{Body: []byte(`{"from":"1"}`), EndOfStream: true}}})
	out = x.handle(&proc.ProcessingRequest{Request: &proc.ProcessingRequest_ResponseHeaders{ResponseHeaders: head(false, ":status", "201", "content-type", "application/json")}})
	if out.ModeOverride.GetResponseBodyMode() != mode.ProcessingMode_BUFFERED_PARTIAL {
		t.Fatal("a JSON response body was not asked for")
	}
	x.handle(&proc.ProcessingRequest{Request: &proc.ProcessingRequest_ResponseBody{ResponseBody: &proc.HttpBody{Body: []byte(`{"transferId":"9`), EndOfStream: false}}})
	x.finish(nil, false)
	s.In.Log.Close()
	if !x.event.Truncated || x.event.Status != 201 || len(x.event.RequestFields) != 1 {
		t.Errorf("event %+v", x.event)
	}
	if n := strings.Count(decisions.String(), "\n"); n != 1 {
		t.Errorf("%d decisions for one request", n)
	}
}

func TestAbandonedRequestIsStillLogged(t *testing.T) {
	s, decisions := start(t, 10)
	x := &exchange{s: s, lane: s.In}
	x.handle(&proc.ProcessingRequest{Request: &proc.ProcessingRequest_RequestHeaders{RequestHeaders: head(false, ":method", "POST", ":path", "/a", "content-type", "application/json")}})
	x.finish(nil, false)
	s.In.Log.Close()
	if strings.Count(decisions.String(), "\n") != 1 {
		t.Error("no decision for an abandoned request")
	}
}

type slowDisk struct{ release chan struct{} }

func (d slowDisk) Write(p []byte) (int, error) { <-d.release; return len(p), nil }

func TestFullQueueCountsLosses(t *testing.T) {
	s, _ := start(t, 1)
	s.In.Log.Close()
	disk := slowDisk{make(chan struct{})}
	l := NewLog(4, s.In.Recorder, disk, func() error { return nil })
	for range 5000 {
		l.Add(&capture.Event{}, guard.Decision{RequestID: strings.Repeat("x", 100)})
	}
	close(disk.release)
	l.Close()
	if l.Lost.Load() == 0 || l.Lost.Load()+l.Written.Load() != 5000 {
		t.Errorf("wrote %d, lost %d", l.Written.Load(), l.Lost.Load())
	}
}

func TestRequestIDsAreNotTrusted(t *testing.T) {
	s, _ := start(t, 10)
	defer s.In.Log.Close()
	for id, kept := range map[string]bool{"bd8da9e2-b9be-4c11-b8c9-b082774019df": true, "asha@example.com": false, "9876543210": false, "": false} {
		if got := s.In.Recorder.SafeID(id, false); (got == id) != kept {
			t.Errorf("%q became %q", id, got)
		}
	}
}

func TestRefusalNeverReachesTheApp(t *testing.T) {
	s, decisions := start(t, 10)
	s.Enforce = guard.NewEnforcer(s.Engine)
	source := s.In.Recorder.Pseudonyms.Pseudonym(privacy.DomainSource, "10.0.0.2")
	if err := s.Enforce.Set(guard.Control{Overrides: []guard.Override{{ID: "o1", Effect: guard.Block, Scope: guard.Scope{Source: source}, Created: time.Now().Add(-time.Minute), Expires: time.Now().Add(time.Hour)}}}); err != nil {
		t.Fatal(err)
	}
	x := &exchange{s: s, lane: s.In}
	out := x.handle(&proc.ProcessingRequest{Request: &proc.ProcessingRequest_RequestHeaders{RequestHeaders: head(true, ":method", "GET", ":path", "/v2/products", "x-forwarded-for", "10.0.0.2")}})
	no := out.GetImmediateResponse()
	if no.GetStatus().GetCode() != 403 || len(no.GetHeaders().GetSetHeaders()) == 0 {
		t.Fatalf("answer %v", out)
	}
	x.finish(nil, false)
	s.In.Log.Close()
	if strings.Count(decisions.String(), "\n") != 1 || !strings.Contains(decisions.String(), `"refused":true`) {
		t.Errorf("log: %s", decisions.String())
	}
}
