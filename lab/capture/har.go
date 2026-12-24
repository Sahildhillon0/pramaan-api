package capture

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type harPair struct{ Name, Value string }

type harEntry struct {
	StartedDateTime string
	ClientIPAddress string `json:"_clientIPAddress"`
	Request         struct {
		Method, URL string
		Headers     []harPair
		PostData    struct{ Text string }
	}
	Response struct {
		Status  int
		Headers []harPair
		Content struct {
			Size           int
			Text, Encoding string
		}
	}
}

func harHeader(pairs []harPair) http.Header {
	h := http.Header{}
	for _, p := range pairs {
		if !strings.HasPrefix(p.Name, ":") {
			h.Add(p.Name, p.Value)
		}
	}
	return h
}

// reads a recorded traffic file; nothing is sent anywhere
func (rec *Recorder) HAR(r io.Reader) (int, error) {
	var file struct {
		Log struct{ Entries []harEntry }
	}
	if err := json.NewDecoder(r).Decode(&file); err != nil {
		return 0, err
	}
	n, unknown := 0, 0
	for i, entry := range file.Log.Entries {
		u, err := url.Parse(entry.Request.URL)
		if err != nil || entry.Request.Method == "" || entry.Response.Status == 0 {
			continue
		}
		head := harHeader(entry.Request.Headers)
		source := entry.ClientIPAddress
		for _, name := range []string{"X-Forwarded-For", "X-Real-Ip", "True-Client-Ip"} {
			if source == "" {
				source = strings.TrimSpace(strings.Split(head.Get(name), ",")[0])
			}
		}
		if source == "" {
			unknown++
		}
		host := rec.Host
		if host == "" {
			host = u.Hostname()
		}
		id := head.Get("X-Request-Id")
		if id == "" {
			id = fmt.Sprintf("har-%06d", i+1)
		}
		body := []byte(entry.Request.PostData.Text)
		when := ""
		if at, err := time.Parse(time.RFC3339Nano, entry.StartedDateTime); err == nil {
			when = at.UTC().Format(time.RFC3339Nano)
		}
		e := rec.Begin(Request{ID: id, Time: when, Method: strings.ToUpper(entry.Request.Method), Path: u.Path,
			Host: host, Query: u.Query(), Header: head, Source: source, Body: body[:min(len(body), maxInspect)], Truncated: len(body) > maxInspect})
		done := func() {}
		if rec.Judge != nil {
			_, done = rec.Judge(e)
		}
		answer := []byte(entry.Response.Content.Text)
		if entry.Response.Content.Encoding == "base64" {
			answer, _ = base64.StdEncoding.DecodeString(entry.Response.Content.Text)
		}
		reply := harHeader(entry.Response.Headers)
		reply.Del("Content-Encoding")
		size := max(entry.Response.Content.Size, len(answer))
		rec.End(e, entry.Response.Status, reply, answer[:min(len(answer), maxInspect)], size, len(answer) > maxInspect)
		done()
		rec.Write(e)
		n++
	}
	rec.NoSource = unknown
	return n, rec.Err()
}
