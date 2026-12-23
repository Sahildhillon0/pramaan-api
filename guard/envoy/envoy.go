package envoy

import (
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"pramaan/guard"
	"pramaan/lab/capture"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	mode "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	proc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	kind "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const outboundKey = "x-pramaan-outbound"

type Lane struct {
	Recorder *capture.Recorder
	Log      *Log
}

type Server struct {
	proc.UnimplementedExternalProcessorServer
	In, Out Lane
	Engine  *guard.Engine
	Enforce *guard.Enforcer
	LabTime bool
	Hops    int
}

type exchange struct {
	s        *Server
	lane     Lane
	host     string
	request  capture.Request
	event    *capture.Event
	decision guard.Decision
	status   int
	header   http.Header
	done     bool
	refusal  *capture.Refusal
}

func (s *Server) Process(stream proc.ExternalProcessor_ProcessServer) error {
	x := &exchange{s: s, lane: s.In, host: s.In.Recorder.Host}
	if md, ok := metadata.FromIncomingContext(stream.Context()); ok && len(md.Get(outboundKey)) > 0 {
		x.lane, x.host = s.Out, md.Get(outboundKey)[0]
	}
	defer x.finish(nil, false)
	for {
		in, err := stream.Recv()
		if errors.Is(err, io.EOF) || status.Code(err) == codes.Canceled {
			return nil
		}
		if err != nil {
			return err
		}
		if err := stream.Send(x.handle(in)); err != nil {
			return err
		}
	}
}

func modes(request, response mode.ProcessingMode_BodySendMode) *mode.ProcessingMode {
	return &mode.ProcessingMode{RequestHeaderMode: mode.ProcessingMode_SEND, ResponseHeaderMode: mode.ProcessingMode_SEND,
		RequestBodyMode: request, ResponseBodyMode: response}
}

func (x *exchange) handle(in *proc.ProcessingRequest) *proc.ProcessingResponse {
	const none, partial = mode.ProcessingMode_NONE, mode.ProcessingMode_BUFFERED_PARTIAL
	switch m := in.Request.(type) {
	case *proc.ProcessingRequest_RequestHeaders:
		out := &proc.ProcessingResponse{Response: &proc.ProcessingResponse_RequestHeaders{RequestHeaders: &proc.HeadersResponse{}}}
		x.open(m.RequestHeaders)
		if !m.RequestHeaders.EndOfStream && capture.IsJSON(x.request.Header) {
			out.ModeOverride = modes(partial, none)
		} else {
			x.decide()
			if x.refusal != nil {
				return x.refuse()
			}
		}
		return out
	case *proc.ProcessingRequest_RequestBody:
		x.request.Body, x.request.Truncated = m.RequestBody.Body, !m.RequestBody.EndOfStream
		x.decide()
		if x.refusal != nil {
			return x.refuse()
		}
		return &proc.ProcessingResponse{Response: &proc.ProcessingResponse_RequestBody{RequestBody: &proc.BodyResponse{}}}
	case *proc.ProcessingRequest_ResponseHeaders:
		out := &proc.ProcessingResponse{Response: &proc.ProcessingResponse_ResponseHeaders{ResponseHeaders: &proc.HeadersResponse{}}}
		x.header, _ = headers(m.ResponseHeaders)
		x.status, _ = strconv.Atoi(x.header.Get(":status"))
		if !m.ResponseHeaders.EndOfStream && capture.IsJSON(x.header) {
			out.ModeOverride = modes(none, partial)
		} else {
			x.finish(nil, false)
		}
		return out
	case *proc.ProcessingRequest_ResponseBody:
		x.finish(m.ResponseBody.Body, !m.ResponseBody.EndOfStream)
		return &proc.ProcessingResponse{Response: &proc.ProcessingResponse_ResponseBody{ResponseBody: &proc.BodyResponse{}}}
	case *proc.ProcessingRequest_RequestTrailers:
		return &proc.ProcessingResponse{Response: &proc.ProcessingResponse_RequestTrailers{RequestTrailers: &proc.TrailersResponse{}}}
	case *proc.ProcessingRequest_ResponseTrailers:
		return &proc.ProcessingResponse{Response: &proc.ProcessingResponse_ResponseTrailers{ResponseTrailers: &proc.TrailersResponse{}}}
	}
	return &proc.ProcessingResponse{}
}

func headers(m *proc.HttpHeaders) (http.Header, string) {
	h, path := http.Header{}, ""
	for _, v := range m.GetHeaders().GetHeaders() {
		value := string(v.RawValue)
		if value == "" {
			value = v.Value
		}
		if v.Key == ":path" {
			path = value
			continue
		}
		h.Add(v.Key, value)
	}
	return h, path
}

func (x *exchange) open(m *proc.HttpHeaders) {
	h, path := headers(m)
	x.request = capture.Request{ID: x.lane.Recorder.SafeID(h.Get("X-Request-Id"), x.s.LabTime), Method: h.Get(":method"), Path: path, Host: x.host, Header: h}
	if u, err := url.ParseRequestURI(path); err == nil {
		x.request.Path, x.request.Query = u.Path, u.Query()
	}
	if x.request.Host == "" {
		x.request.Host = h.Get(":authority")
	}
	if x.s.LabTime {
		x.request.Time = h.Get("X-Lab-Time")
	}
	hops := strings.Split(strings.Join(h.Values("X-Forwarded-For"), ","), ",")
	x.request.Source = strings.TrimSpace(hops[max(0, len(hops)-1-x.s.Hops)])
}

func (x *exchange) decide() {
	began := time.Now()
	x.event = x.lane.Recorder.Begin(x.request)
	x.decision = x.s.Engine.Decide(x.event)
	if x.s.Enforce != nil {
		x.decision, x.refusal = x.s.Enforce.Apply(x.event, x.decision)
	}
	x.decision.Micros = time.Since(began).Microseconds()
}

func (x *exchange) refuse() *proc.ProcessingResponse {
	x.done = true
	x.event.Refuse(x.refusal)
	x.decision = x.s.Engine.Finish(x.event, x.decision)
	x.lane.Log.Add(x.event, x.decision)
	set := &proc.HeaderMutation{}
	for _, k := range slices.Sorted(maps.Keys(x.refusal.Header)) {
		set.SetHeaders = append(set.SetHeaders, &core.HeaderValueOption{Header: &core.HeaderValue{Key: k, RawValue: []byte(x.refusal.Header[k])},
			AppendAction: core.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD})
	}
	return &proc.ProcessingResponse{Response: &proc.ProcessingResponse_ImmediateResponse{ImmediateResponse: &proc.ImmediateResponse{
		Status: &kind.HttpStatus{Code: kind.StatusCode(x.refusal.Status)}, Headers: set, Body: x.refusal.Body, Details: "pramaan_" + x.decision.Applied}}}
}

func (x *exchange) finish(body []byte, cut bool) {
	if x.done || x.request.Method == "" {
		return
	}
	x.done = true
	if x.event == nil {
		x.request.Truncated = true
		x.decide()
	}
	size := len(body)
	if n, err := strconv.Atoi(x.header.Get("Content-Length")); err == nil {
		size = n
	}
	if x.header == nil {
		x.header = http.Header{}
	}
	x.lane.Recorder.End(x.event, x.status, x.header, body, size, cut)
	x.decision = x.s.Engine.Finish(x.event, x.decision)
	x.lane.Log.Add(x.event, x.decision)
}
