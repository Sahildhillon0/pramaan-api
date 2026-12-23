package traffic

import (
	"time"

	"pramaan/lab/paisabank"
)

func (b *builder) owners() {
	at := func(minutes int) time.Duration { return time.Duration(minutes) * time.Minute }
	customer := func(a *Actor, u *paisabank.User) { a.Get("/v1/customers/" + u.CustomerID) }
	b.add("guessed_customers", Attack, at(60), b.fresh(), legacyAgent, func(a *Actor) {
		a.Login("v2")
		a.Hostile(true)
		for n := range 20 {
			a.Wait(90 * time.Second)
			customer(a, b.users[firstOrdinary+n])
		}
	})
	b.add("guessed_customers_slow", Attack, at(120), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		a.Hostile(true)
		for n := range 12 {
			a.Wait(30 * time.Minute)
			customer(a, b.users[firstOrdinary+(n*7)%30])
		}
	})
	b.add("guessed_customers_between_own", Attack, at(180), b.fresh(), webAgent, func(a *Actor) {
		a.Login("v2")
		for n := range 12 {
			a.Harmless()
			customer(a, a.User)
			a.Wait(time.Minute)
			a.Hostile(true)
			customer(a, b.users[firstLegacy+n*2])
			a.Wait(time.Minute)
		}
	})
	b.add("one_wrong_customer", Twin, at(200), b.fresh(), legacyAgent, func(a *Actor) {
		a.Login("v2")
		customer(a, b.users[30])
		a.Wait(time.Minute)
		for range 4 {
			customer(a, a.User)
			a.Wait(time.Minute)
		}
	})
	b.add("support_uses_customer_page", Twin, at(220), b.users[1], webAgent, func(a *Actor) {
		a.Login("v2")
		for n := range 10 {
			a.Wait(time.Minute)
			customer(a, b.users[firstOrdinary+n])
		}
	})
	for i := range 8 {
		b.add("own_customer_page", Twin, at(240+i*3), b.users[firstOrdinary+i], appAgent, func(a *Actor) {
			a.Login("v2")
			for range 3 {
				a.Wait(time.Minute)
				customer(a, a.User)
			}
		})
	}
}
