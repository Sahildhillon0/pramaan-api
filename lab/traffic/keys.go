package traffic

import (
	"time"

	"pramaan/lab/paisabank"
)

func (b *builder) keys() {
	call := func(name, kind string, start time.Duration, ip, agent string, count int, gap time.Duration) {
		b.add(name, kind, start, nil, agent, func(a *Actor) {
			a.apiKey = paisabank.PartnerKey
			if ip != "" {
				a.IP = ip
			}
			if kind == Attack {
				a.Hostile(true)
			}
			for range count {
				a.Get("/partner/settlements")
				a.Wait(gap)
			}
		})
	}
	call("stolen_key", Attack, 2*time.Hour, "", "python-requests/2.32", 12, 10*time.Minute)
	call("stolen_key_same_program", Attack, 4*time.Hour, "", partnerAgent, 12, 10*time.Minute)
	call("stolen_key_bulk", Attack, 6*time.Hour, "", "curl/8.2", 90, 2*time.Second)
	call("partner_new_version", Twin, 5*time.Hour, partnerIP, "settlement-job/1.5", 6, time.Hour)
	call("partner_moves_server", Twin, 14*time.Hour, "", partnerAgent, 8, time.Hour)
	b.add("partner_moves_and_updates", Twin, 24*time.Hour, nil, "settlement-job/2.0", func(a *Actor) {
		a.apiKey = paisabank.PartnerKey
		for range 8 {
			a.Get("/partner/settlements")
			a.Wait(time.Hour)
		}
	})
}
