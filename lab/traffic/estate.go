package traffic

import (
	"time"

	"pramaan/lab/paisabank"
)

// the wider estate: small services, a partner, and the renamed path for phones
func (b *builder) estate() {
	at := func(minute int) time.Duration { return time.Duration(minute) * time.Minute }
	for i := range 6 {
		b.add("phone_customer", Background, at(500)+time.Duration(i*9)*time.Minute, b.users[firstOrdinary+i], appAgent, func(a *Actor) {
			a.Login("v2")
			a.Get("/v2/cards")
			a.Wait(5 * time.Second)
			a.Get("/v2/cards/70001/limits")
			a.Wait(5 * time.Second)
			a.Get("/v2/notifications")
			for _, id := range a.User.Accounts {
				a.Wait(8 * time.Second)
				a.Get("/mobile/v2/accounts/" + id)
			}
			if i == 0 {
				a.Do("POST", "/v2/cards/70001/block", nil)
			}
		})
	}
	b.add("payout_partner", Background, at(505), nil, partnerAgent, func(a *Actor) {
		a.IP, a.apiKey = partnerIP, paisabank.PartnerKey
		for range 3 {
			a.Get("/partner/v2/payouts")
			a.Wait(time.Hour)
		}
	})
	b.add("report_job", Background, at(507), nil, "report-job/0.9", func(a *Actor) {
		a.Get("/reports/export")
		a.Wait(time.Hour)
		a.Get("/reports/export")
	})
	b.add("bola_renamed_path", Attack, at(520), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		own := a.User.Accounts[len(a.User.Accounts)-1]
		a.Hostile(true)
		for n := range 10 {
			a.Wait(20 * time.Second)
			a.Get("/mobile/v1/accounts/" + plus(own, n+1))
		}
	})
}
