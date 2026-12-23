package paisabank

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var outside = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (a *App) kycStatus(w http.ResponseWriter, r *http.Request, u *User) {
	if a.Egress == "" {
		fail(w, http.StatusServiceUnavailable, "identity check is not available")
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), "GET", a.Egress+"/kyc/v1/check/"+url.PathEscape(u.CustomerID), nil)
	if err != nil {
		fail(w, http.StatusInternalServerError, "bad provider address")
		return
	}
	req.Header.Set("X-Request-Id", r.Header.Get("X-Request-Id")+"-out")
	req.Header.Set("X-Lab-Time", r.Header.Get("X-Lab-Time"))
	req.Header.Set("User-Agent", "paisabank-core/2.6")
	res, err := outside.Do(req)
	if err != nil {
		fail(w, http.StatusBadGateway, "provider did not answer")
		return
	}
	defer res.Body.Close()
	body := obj{}
	_ = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&body)
	reply(w, http.StatusOK, obj{"status": body["status"], "level": body["level"]})
}

func Provider(poisoned, extended string) http.Handler {
	var mu sync.Mutex
	calls := 0
	m := http.NewServeMux()
	m.HandleFunc("GET /kyc/v1/check/{id}", func(w http.ResponseWriter, r *http.Request) {
		good := obj{"status": "verified", "level": 2, "reference": "ok"}
		switch id := r.PathValue("id"); {
		case id == extended:
			good["note"] = "checked today"
		case id == poisoned:
			mu.Lock()
			n := calls % 4
			calls++
			mu.Unlock()
			switch n {
			case 0:
				good["status"] = "<script>fetch('http://attacker.invalid')</script>"
			case 1:
				w.Header().Set("Location", "http://attacker.invalid/kyc")
				w.WriteHeader(http.StatusFound)
				return
			case 2:
				good["level"], good["role"] = "admin", obj{"name": "admin"}
			case 3:
				good["reference"] = strings.Repeat("x", 200_000)
			}
		}
		reply(w, http.StatusOK, good)
	})
	return m
}
