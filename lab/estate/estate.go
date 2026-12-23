package estate

import (
	"net/http"
	"strings"
)

// stands in for the gateway and the small services that are not really deployed
func Handler(bank http.Handler) http.Handler {
	m := http.NewServeMux()
	say := func(pattern, body string) {
		m.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(pattern, "GET /reports") && r.Header.Get("Authorization")+r.Header.Get("X-Api-Key") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		})
	}
	say("GET /v2/cards", `{"cards":[{"id":"70001","last4":"4242"}]}`)
	say("POST /v2/cards/{id}/block", `{"ok":true}`)
	say("GET /v2/cards/{id}/limits", `{"daily":50000}`)
	say("GET /partner/v2/payouts", `{"payouts":[{"id":"9001","amount":120}]}`)
	say("GET /v2/notifications", `{"notifications":[]}`)
	say("GET /reports/export", `{"rows":[]}`)
	m.Handle("/mobile/", http.StripPrefix("/mobile", bank))
	m.Handle("/", bank)
	return m
}
