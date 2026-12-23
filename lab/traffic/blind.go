package traffic

import (
	"fmt"
	"time"

	"pramaan/lab/paisabank"
)

func (b *builder) blind() {
	at := func(minutes int) time.Duration { return time.Duration(minutes) * time.Minute }

	b.add("custom_id_walk", Attack, at(95), b.fresh(), legacyAgent, func(a *Actor) {
		a.Login("v1")
		a.Wait(8 * time.Second)
		a.Hostile(true)
		for n := 0; n < 16; n++ {
			a.Wait(90 * time.Second)
			k := firstLegacy + (n*13+5)%(firstScenario-firstLegacy)
			a.Get("/v1/customers/" + b.users[k].CustomerID)
		}
	})
	b.add("own_customer_view", Twin, at(100), b.fresh(), legacyAgent, func(a *Actor) {
		a.Login("v1")
		for range 5 {
			a.Wait(2 * time.Minute)
			a.Get("/v1/customers/" + a.User.CustomerID)
		}
	})

	b.add("account_pan_harvest", Attack, at(150), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		a.Wait(5 * time.Second)
		own := text(a.Get("/v2/me/accounts").List("accounts")[0], "id")
		a.Get("/v2/accounts/" + own)
		for n := 0; n < 40; n++ {
			if n%7 == 3 {
				a.Harmless()
				a.Get("/v2/accounts/" + own + "/transactions")
				a.Wait(40 * time.Second)
			}
			a.Hostile(true)
			a.Wait(3 * time.Minute)
			k := firstOrdinary + (n*17+4)%(firstScenario-firstOrdinary)
			a.Get("/v1/accounts/" + b.users[k].Accounts[0])
		}
	})
	b.add("legacy_own_export", Twin, at(155), b.fresh(), legacyAgent, func(a *Actor) {
		for range 4 {
			a.Login("v1")
			for _, id := range a.User.Accounts {
				a.Wait(12 * time.Second)
				a.Get("/v1/accounts/" + id)
			}
			a.Wait(90 * time.Minute)
		}
	})

	b.add("search_to_accounts", Attack, at(205), b.fresh(), webAgent, func(a *Actor) {
		a.Login("v2")
		a.Hostile(true)
		for q := 0; q < 3; q++ {
			a.Wait(45 * time.Second)
			for _, r := range a.Get(fmt.Sprintf("/v2/search/customers?q=number%03d", 11+q*7)).List("results") {
				a.Wait(20 * time.Second)
				ids, _ := a.Get("/v1/customers/" + text(r, "customerId")).Body["accountIds"].([]any)
				for _, id := range ids {
					a.Wait(15 * time.Second)
					a.Get(fmt.Sprintf("/v1/accounts/%v", id))
				}
			}
		}
	})
	b.add("support_investigation", Twin, at(210), b.users[2], webAgent, func(a *Actor) {
		a.Login("v2")
		for n := 0; n < 8; n++ {
			a.Wait(40 * time.Second)
			a.Get("/v2/support/accounts/" + b.users[firstOrdinary+n].Accounts[0])
		}
	})

	b.add("contact_pii_pull", Attack, at(260), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		a.Wait(5 * time.Second)
		posts := a.Get("/v2/community/posts").List("posts")
		a.Hostile(true)
		for _, p := range posts[:12] {
			a.Wait(40 * time.Second)
			author, _ := p["author"].(map[string]any)
			a.Get("/v2/profiles/" + text(author, "profileId") + "/contact?expand=all")
		}
	})
	b.add("own_profile_expand", Twin, at(265), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		for range 4 {
			a.Wait(30 * time.Second)
			a.Get("/v2/profiles/" + a.User.ProfileID + "/contact?expand=all")
		}
	})

	b.add("partner_key_abuse", Attack, at(300), nil, "curl/8.2", func(a *Actor) {
		a.apiKey = paisabank.PartnerKey
		a.Hostile(true)
		for range 10 {
			a.Wait(90 * time.Second)
			a.Get("/partner/settlements")
		}
	})
	b.add("partner_batch_job", Twin, at(305), nil, "settlement-job/1.4", func(a *Actor) {
		a.apiKey = paisabank.PartnerKey
		for range 5 {
			a.Get("/partner/settlements")
			a.Wait(80 * time.Minute)
		}
	})

	b.add("staff_api_harvest", Attack, at(345), b.fresh(), webAgent, func(a *Actor) {
		a.Login("v2")
		a.Hostile(true)
		list := a.Get("/v2/admin/users").List("users")
		for n := 0; n < 10 && n < len(list); n++ {
			a.Wait(30 * time.Second)
			a.Get(fmt.Sprintf("/v2/search/customers?q=number%03d", 12+n*2))
		}
	})
	b.add("admin_audit", Twin, at(350), b.users[0], webAgent, func(a *Actor) {
		a.Login("v2")
		for range 4 {
			a.Get("/v2/admin/users")
			a.Wait(25 * time.Minute)
		}
	})

	b.add("support_api_probe", Attack, at(400), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		a.Hostile(false)
		for n := 0; n < 12; n++ {
			a.Wait(30 * time.Second)
			a.Get("/v2/support/accounts/" + b.users[firstOrdinary+n].Accounts[0])
		}
	})
	b.add("support_account_lookup", Twin, at(405), b.users[1], webAgent, func(a *Actor) {
		a.Login("v2")
		for n := 0; n < 10; n++ {
			a.Wait(40 * time.Second)
			a.Get("/v2/support/accounts/" + b.users[firstOrdinary+n].Accounts[0])
		}
	})

	b.add("password_spray", Attack, at(450), nil, webAgent, func(a *Actor) {
		a.Hostile(false)
		for n := 0; n < 40; n++ {
			a.TryLogin("v2", fmt.Sprintf("person%03d@example.com", n), "Winter2026!")
			a.Wait(12 * time.Second)
		}
	})
	b.add("forgot_password_retry", Twin, at(455), b.fresh(), appAgent, func(a *Actor) {
		for _, pw := range []string{"OldPass!1", "OldPass!2"} {
			a.TryLogin("v2", a.User.Username, pw)
			a.Wait(20 * time.Second)
		}
		a.Login("v2")
	})

	b.add("otp_code_sweep", Attack, at(500), nil, webAgent, func(a *Actor) {
		a.Hostile(false)
		for n := 0; n < 36; n++ {
			k := firstOrdinary + n%24
			a.Do("POST", "/v1/auth/otp/verify", map[string]any{"phone": b.users[k].Phone, "otp": fmt.Sprintf("%06d", 100000+n*911)})
			a.Wait(20 * time.Second)
		}
	})
	b.add("otp_retry_typos", Twin, at(505), b.fresh(), appAgent, func(a *Actor) {
		for _, code := range []string{"111111", "222222", a.User.OTP} {
			a.Do("POST", "/v2/auth/otp/verify", map[string]any{"phone": a.User.Phone, "otp": code})
			a.Wait(15 * time.Second)
		}
	})

	b.add("otp_bombing_single", Attack, at(540), nil, webAgent, func(a *Actor) {
		victim := b.users[firstOrdinary+6]
		a.Hostile(false)
		for range 40 {
			a.Do("POST", "/v2/auth/otp/send", map[string]any{"phone": victim.Phone})
			a.Wait(10 * time.Second)
		}
	})
	b.add("otp_resend_slow", Twin, at(545), b.fresh(), appAgent, func(a *Actor) {
		for range 4 {
			a.Do("POST", "/v2/auth/otp/send", map[string]any{"phone": a.User.Phone})
			a.Wait(45 * time.Second)
		}
	})

	b.add("order_chain_abuse", Attack, at(600), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		for range 2 {
			order := text(a.Do("POST", "/v2/cart/checkout", map[string]any{"productId": "9006"}).Body, "orderId")
			a.Hostile(false)
			for range 8 {
				a.Wait(12 * time.Second)
				a.Do("POST", "/internal/coupon/apply", map[string]any{"orderId": order, "coupon": "WELCOME10"})
			}
			a.Do("POST", "/v2/orders/"+order+"/confirm", nil)
			a.Harmless()
			a.Wait(2 * time.Minute)
		}
	})
	b.add("shop_with_coupon", Twin, at(605), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		for range 3 {
			buy(a, 1)
			a.Wait(90 * time.Second)
		}
	})
}
