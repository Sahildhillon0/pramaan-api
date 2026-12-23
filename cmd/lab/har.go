package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
)

// raw synthetic traffic for other tools, kept only in the private folder
type har struct {
	mu      sync.Mutex
	entries []map[string]any
}

func pairs(h http.Header) []map[string]string {
	out := []map[string]string{}
	for k, values := range h {
		for _, v := range values {
			out = append(out, map[string]string{"name": k, "value": v})
		}
	}
	return out
}

func (h *har) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		answer := rec.Body.Bytes()
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(answer)
		query := []map[string]string{}
		for k, values := range r.URL.Query() {
			for _, v := range values {
				query = append(query, map[string]string{"name": k, "value": v})
			}
		}
		request := map[string]any{"method": r.Method, "url": "http://api.paisabank.local" + r.URL.RequestURI(), "httpVersion": "HTTP/1.1",
			"headers": append(pairs(r.Header), map[string]string{"name": "Host", "value": "api.paisabank.local"}), "queryString": query, "cookies": []any{}, "headersSize": -1, "bodySize": len(body)}
		if len(body) > 0 {
			request["postData"] = map[string]any{"mimeType": "application/json", "text": string(body)}
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.entries = append(h.entries, map[string]any{"startedDateTime": r.Header.Get("X-Lab-Time"), "time": 1, "request": request,
			"response": map[string]any{"status": rec.Code, "statusText": http.StatusText(rec.Code), "httpVersion": "HTTP/1.1", "headers": pairs(rec.Header()), "cookies": []any{},
				"content": map[string]any{"size": len(answer), "mimeType": "application/json", "text": string(answer)}, "redirectURL": "", "headersSize": -1, "bodySize": len(answer)},
			"cache": map[string]any{}, "timings": map[string]any{"send": 0, "wait": 1, "receive": 0}})
	})
}

func (h *har) save(path string) error {
	data, err := json.Marshal(map[string]any{"log": map[string]any{"version": "1.2", "creator": map[string]string{"name": "paisabank-lab", "version": "1"}, "entries": h.entries}})
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
