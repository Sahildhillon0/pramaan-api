package traffic

import (
	"fmt"
	"time"
)

func (b *builder) limits() {
	b.add("slow_contact_reader", Attack, time.Hour, b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		posts := a.Get("/v2/community/posts").List("posts")
		a.Hostile(true)
		for n := range 360 {
			author, _ := posts[n%len(posts)]["author"].(map[string]any)
			a.Wait(time.Minute)
			a.Get("/v2/profiles/" + text(author, "profileId") + "/contact")
		}
	})
	b.add("slow_account_reader", Attack, time.Hour, b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		a.Hostile(true)
		for n := range 72 {
			a.Wait(5 * time.Minute)
			a.Get("/v1/accounts/" + b.users[firstOrdinary+n%(firstScenario-firstOrdinary)].Accounts[0])
		}
	})

	const office = "10.95.0.1"
	b.add("stuffing_from_office", Attack, 2*time.Hour, nil, "python-requests/2.32", func(a *Actor) {
		a.IP = office
		a.Hostile(false)
		for n := range 40 {
			a.TryLogin("v2", fmt.Sprintf("leaked%03d@example.com", n), "Leaked2026!")
			a.Wait(10 * time.Second)
		}
	})
	for i := range 12 {
		b.add("office_worker", Twin, 2*time.Hour-5*time.Minute+time.Duration(i*2)*time.Minute, b.users[firstOrdinary+i], webAgent, func(a *Actor) {
			a.IP = office
			a.Login("v2")
			for range 6 {
				a.Wait(2 * time.Minute)
				a.Get("/v2/me/accounts")
			}
		})
	}

	for i := range 6 {
		b.add("faked_release", Attack, 5*time.Hour+time.Duration(i*30)*time.Second, b.fresh(), appAgent, func(a *Actor) {
			a.Login("v2")
			for range 8 {
				a.Harmless()
				order := text(a.Do("POST", "/v2/cart/checkout", map[string]any{"productId": "9004"}).Body, "orderId")
				a.Wait(20 * time.Second)
				a.Hostile(false)
				a.Do("POST", "/v2/orders/"+order+"/confirm", nil)
				a.Wait(20 * time.Second)
			}
		})
	}
}
