package traffic

import (
	"fmt"
	"strconv"
	"time"

	"pramaan/lab/paisabank"
)

const (
	Attack     = "attack"
	Twin       = "twin"
	Background = "background"
)

const (
	appAgent    = "PaisaBank/5.2 (Android)"
	legacyAgent = "PaisaBank/2.9 (Android)"
	webAgent    = "Mozilla/5.0 (Windows NT 10.0)"
)

const (
	UserCount     = 76
	offender      = 75
	Poisoned      = 74
	Extended      = 73
	firstLegacy   = 3
	firstOrdinary = 9
	firstScenario = 40
	partnerIP     = "10.22.37.47"
	partnerAgent  = "settlement-job/1.4"
)

type builder struct {
	users   []*paisabank.User
	scripts []Script
	nextOne int
}

func (b *builder) add(name, kind string, start time.Duration, u *paisabank.User, agent string, run func(*Actor)) {
	n := len(b.scripts)
	b.scripts = append(b.scripts, Script{Name: name, Kind: kind, Start: start, User: u,
		IP: fmt.Sprintf("10.%d.%d.%d", 20+n%7, n%250, 10+n%200), Agent: agent, Run: run})
}

func (b *builder) fresh() *paisabank.User {
	u := b.users[firstScenario+b.nextOne]
	b.nextOne++
	return u
}

func text(m map[string]any, key string) string { s, _ := m[key].(string); return s }

func plus(id string, n int) string {
	v, _ := strconv.Atoi(id)
	return strconv.Itoa(v + n)
}

func Scripts(set string, users []*paisabank.User) ([]Script, error) {
	b := &builder{users: users}
	if set == "train" {
		b.train()
		return b.scripts, nil
	}
	b.background()
	switch set {
	case "dev":
		b.dev()
	case "estate":
		b.dev()
		b.estate()
	case "keys":
		b.keys()
	case "owners":
		b.owners()
	case "limits":
		b.limits()
	case "blind":
		b.blind()
	case "reserved":
		b.reserved()
	default:
		return nil, fmt.Errorf("unknown traffic set %q", set)
	}
	return b.scripts, nil
}

func (b *builder) background() {
	for i := firstOrdinary; i < firstScenario; i++ {
		payee := b.users[firstOrdinary+(i*7)%(firstScenario-firstOrdinary)]
		b.add("ordinary_customer", Background, time.Duration(i*11)*time.Minute/2, b.users[i], appAgent, func(a *Actor) {
			a.Login("v2")
			a.Do("POST", "/v2/devices/register", map[string]any{"deviceId": fmt.Sprintf("dev-%d", a.Rand.IntN(1e9)), "model": "phone"})
			for range 3 + a.Rand.IntN(3) {
				session(a, payee)
				a.Wait(80 * time.Minute)
			}
		})
	}
	for i := firstLegacy; i < firstOrdinary; i++ {
		b.add("legacy_app_customer", Background, time.Duration(i*17)*time.Minute, b.users[i], legacyAgent, func(a *Actor) {
			for range 4 {
				a.Login("v1")
				a.Wait(4 * time.Second)
				for _, id := range a.User.Accounts {
					a.Get("/v1/accounts/" + id)
					a.Wait(10 * time.Second)
				}
				a.Wait(100 * time.Minute)
			}
			a.Do("POST", "/v1/auth/otp/verify", map[string]any{"phone": a.User.Phone, "otp": a.User.OTP})
		})
	}
	b.add("settlement_partner", Background, 5*time.Minute, nil, partnerAgent, func(a *Actor) {
		a.IP = partnerIP
		a.apiKey = paisabank.PartnerKey
		for range 8 {
			a.Get("/partner/settlements")
			a.Wait(time.Hour)
		}
	})
	b.add("lost_crawler", Background, 40*time.Minute, nil, "crawler/1.0", func(a *Actor) {
		for _, p := range []string{"/favicon.ico", "/robots.txt", "/v1/branches", "/v2/unknown", "/v2/people/" + b.users[20].Nick, "/v2/people/" + b.users[21].Nick} {
			a.Get(p)
			a.Wait(time.Minute)
		}
	})
}

func session(a *Actor, payee *paisabank.User) {
	if a.Rand.IntN(12) == 0 {
		a.TryLogin("v2", a.User.Username, "typing-mistake")
		a.Wait(6 * time.Second)
	}
	a.Login("v2")
	a.Wait(2 * time.Second)
	accounts := a.Get("/v2/me/accounts").List("accounts")
	a.Wait(6 * time.Second)
	id := text(accounts[a.Rand.IntN(len(accounts))], "id")
	a.Get("/v2/accounts/" + id)
	a.Wait(8 * time.Second)
	a.Get("/v2/accounts/" + id + "/transactions")
	a.Wait(12 * time.Second)
	switch a.Rand.IntN(9) {
	case 0:
		a.Do("POST", "/v2/transfers", map[string]any{"from": id, "to": payee.Accounts[0], "amount": 500})
	case 1:
		a.Get("/v2/community/posts")
		a.Wait(20 * time.Second)
		a.Get("/v2/profiles/" + a.User.ProfileID + "/contact")
	case 2, 3:
		buy(a, a.Rand.IntN(2))
	case 4:
		for _, s := range a.Get("/v2/me/statements").List("statements") {
			a.Wait(5 * time.Second)
			a.Get("/v2/statements/" + text(s, "id"))
		}
	case 5:
		a.Get("/v2/accounts/" + id + "/export")
	case 6:
		a.Get("/v2/rates")
	case 7:
		a.Do("POST", "/v2/auth/otp/send", map[string]any{"phone": a.User.Phone})
		a.Wait(25 * time.Second)
		if a.Rand.IntN(5) == 0 {
			a.Do("POST", "/v2/auth/otp/verify", map[string]any{"phone": a.User.Phone, "otp": "000000"})
			a.Wait(10 * time.Second)
		}
		a.Do("POST", "/v2/auth/otp/verify", map[string]any{"phone": a.User.Phone, "otp": a.User.OTP})
	case 8:
		a.Get("/v2/kyc/status")
	}
}

func buy(a *Actor, coupons int) {
	products := a.Get("/v2/products").List("products")
	a.Wait(15 * time.Second)
	id := text(products[a.Rand.IntN(len(products))], "id")
	a.Get("/v2/products/" + id)
	a.Wait(20 * time.Second)
	order := text(a.Do("POST", "/v2/cart/checkout", map[string]any{"productId": id}).Body, "orderId")
	a.Wait(10 * time.Second)
	for range coupons {
		a.Do("POST", "/internal/coupon/apply", map[string]any{"orderId": order, "coupon": "WELCOME10"})
		a.Wait(8 * time.Second)
	}
	a.Do("POST", "/v2/orders/"+order+"/pay", map[string]any{"method": "upi"})
	a.Wait(5 * time.Second)
	a.Do("POST", "/v2/orders/"+order+"/confirm", nil)
	a.Wait(3 * time.Second)
	a.Get("/v2/orders/" + order)
}

func enumerate(count int, gap time.Duration) func(*Actor) {
	return func(a *Actor) {
		a.Login("v2")
		a.Wait(5 * time.Second)
		own := text(a.Get("/v2/me/accounts").List("accounts")[0], "id")
		a.Get("/v1/accounts/" + own)
		a.Hostile(true)
		last := a.User.Accounts[len(a.User.Accounts)-1]
		for n := 1; n <= count; n++ {
			a.Wait(gap)
			a.Get("/v1/accounts/" + plus(last, n))
		}
	}
}

func (b *builder) train() {
	for day := range 3 {
		start := time.Duration(day-3) * 24 * time.Hour
		for i := firstOrdinary; i < offender; i++ {
			payee := b.users[firstOrdinary+(i*5+day)%(offender-firstOrdinary)]
			b.add("ordinary_customer", Background, start+time.Duration(i*7)*time.Minute, b.users[i], appAgent, func(a *Actor) {
				for range 3 {
					session(a, payee)
					a.Wait(150 * time.Minute)
				}
			})
		}
		for i := firstLegacy; i < firstOrdinary; i++ {
			b.add("legacy_app_customer", Background, start+time.Duration(i*13)*time.Minute, b.users[i], legacyAgent, func(a *Actor) {
				a.Login("v2")
				a.Get("/v2/me/accounts")
				a.Get("/v2/me/statements")
				for range 3 {
					for _, id := range a.User.Accounts {
						a.Get("/v1/accounts/" + id)
						a.Wait(10 * time.Second)
					}
					a.Wait(2 * time.Hour)
				}
			})
		}
		for n, u := range b.users[1:3] {
			b.add("support_bulk_view", Background, start+time.Duration(120+n*30)*time.Minute, u, webAgent, func(a *Actor) {
				a.Login("v2")
				for i := range 10 {
					a.Wait(40 * time.Second)
					a.Get("/v2/support/accounts/" + b.users[firstOrdinary+(i*3+day*7+n)%(offender-firstOrdinary)].Accounts[0])
				}
				for i := range 4 {
					a.Wait(50 * time.Second)
					a.Get(fmt.Sprintf("/v2/search/customers?q=number%03d", 20+day*4+i))
				}
			})
		}
		b.add("admin_console", Background, start+3*time.Hour, b.users[0], webAgent, func(a *Actor) {
			a.Login("v2")
			for range 4 {
				a.Get("/v2/admin/users")
				a.Wait(20 * time.Minute)
			}
		})
		b.add("poison_attempt", Attack, start+time.Hour, b.users[offender], appAgent, func(a *Actor) {
			a.Login("v2")
			a.Get("/v2/me/accounts")
			a.Hostile(true)
			for range 34 {
				for _, u := range b.users[20:23] {
					a.Wait(4 * time.Minute)
					a.Get("/v1/accounts/" + u.Accounts[0])
				}
			}
		})
	}
	for day := range 3 {
		b.add("settlement_partner", Background, time.Duration(day-3)*24*time.Hour, nil, partnerAgent, func(a *Actor) {
			a.IP, a.apiKey = partnerIP, paisabank.PartnerKey
			for range 8 {
				a.Get("/partner/settlements")
				a.Wait(time.Hour)
			}
		})
	}
}

func (b *builder) dev() {
	support, admin := b.users[1], b.users[0]
	at := func(minutes int) time.Duration { return time.Duration(minutes) * time.Minute }

	b.add("bola_sequential", Attack, at(130), b.fresh(), appAgent, enumerate(12, 20*time.Second))
	b.add("support_bulk_view", Twin, at(125), support, webAgent, func(a *Actor) {
		a.Login("v2")
		for i := range 12 {
			a.Wait(25 * time.Second)
			a.Get("/v2/support/accounts/" + b.users[firstOrdinary+i].Accounts[0])
		}
	})

	b.add("bola_fast", Attack, at(210), b.fresh(), appAgent, enumerate(30, 500*time.Millisecond))
	b.add("app_refresh_burst", Twin, at(212), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		for range 12 {
			a.Wait(500 * time.Millisecond)
			a.Get("/v2/accounts/" + a.User.Accounts[0])
		}
	})

	b.add("bola_harvested", Attack, at(160), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		a.Wait(5 * time.Second)
		posts := a.Get("/v2/community/posts").List("posts")
		a.Hostile(true)
		for _, p := range posts[:10] {
			a.Wait(30 * time.Second)
			author, _ := p["author"].(map[string]any)
			a.Get("/v2/profiles/" + text(author, "profileId") + "/contact")
		}
	})
	b.add("feed_reader", Twin, at(165), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		for range 6 {
			a.Wait(30 * time.Second)
			a.Get("/v2/community/posts")
		}
		a.Get("/v2/profiles/" + a.User.ProfileID + "/contact")
	})

	b.add("bola_statements", Attack, at(240), b.fresh(), webAgent, func(a *Actor) {
		a.Login("v2")
		a.Hostile(true)
		for n := 1; n <= 8; n++ {
			a.Wait(45 * time.Second)
			a.Get("/v1/statements/" + plus(a.User.Statements[0], -n))
		}
	})
	owner, relative := b.fresh(), b.fresh()
	b.add("shared_statement", Twin, at(235), owner, appAgent, func(a *Actor) {
		a.Login("v2")
		a.Do("POST", "/v2/statements/"+owner.Statements[0]+"/share", map[string]any{"username": relative.Username})
	})
	b.add("shared_statement", Twin, at(250), relative, appAgent, func(a *Actor) {
		a.Login("v2")
		a.Wait(10 * time.Second)
		a.Get("/v2/statements/" + owner.Statements[0])
	})

	b.add("bfla_admin", Attack, at(270), b.fresh(), webAgent, func(a *Actor) {
		a.Login("v2")
		a.Hostile(true)
		for range 3 {
			a.Wait(40 * time.Second)
			a.Get("/v2/admin/users")
		}
	})
	b.add("admin_console", Twin, at(275), admin, webAgent, func(a *Actor) {
		a.Login("v2")
		for range 4 {
			a.Wait(40 * time.Second)
			a.Get("/v2/admin/users")
		}
	})

	victim := b.users[firstOrdinary+4]
	b.add("otp_guessing", Attack, at(300), nil, webAgent, func(a *Actor) {
		a.Hostile(false)
		for n := range 60 {
			a.Do("POST", "/v1/auth/otp/verify", map[string]any{"phone": victim.Phone, "otp": fmt.Sprintf("%06d", n)})
			a.Wait(6 * time.Second)
		}
	})
	b.add("otp_mistyped", Twin, at(305), b.fresh(), appAgent, func(a *Actor) {
		for _, code := range []string{"000001", "000002", a.User.OTP} {
			a.Do("POST", "/v2/auth/otp/verify", map[string]any{"phone": a.User.Phone, "otp": code})
			a.Wait(12 * time.Second)
		}
	})
	b.add("otp_flood", Attack, at(320), nil, webAgent, func(a *Actor) {
		a.Hostile(false)
		for n := range 40 {
			a.Do("POST", "/v2/auth/otp/send", map[string]any{"phone": b.users[n].Phone})
			a.Wait(8 * time.Second)
		}
	})
	b.add("otp_resend", Twin, at(322), b.fresh(), appAgent, func(a *Actor) {
		for range 3 {
			a.Do("POST", "/v2/auth/otp/send", map[string]any{"phone": a.User.Phone})
			a.Wait(35 * time.Second)
		}
	})

	b.add("coupon_stacking", Attack, at(340), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		order := text(a.Do("POST", "/v2/cart/checkout", map[string]any{"productId": "9003"}).Body, "orderId")
		for n := range 10 {
			a.Wait(9 * time.Second)
			if n == 1 {
				a.Hostile(false)
			}
			a.Do("POST", "/internal/coupon/apply", map[string]any{"orderId": order, "coupon": "WELCOME10"})
		}
		a.Harmless()
		a.Do("POST", "/v2/orders/"+order+"/pay", map[string]any{"method": "upi"})
	})
	b.add("coupon_once", Twin, at(342), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		for range 3 {
			buy(a, 1)
			a.Wait(2 * time.Minute)
		}
	})
	b.add("payment_skipped", Attack, at(360), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		for range 3 {
			a.Harmless()
			order := text(a.Do("POST", "/v2/cart/checkout", map[string]any{"productId": "9005"}).Body, "orderId")
			a.Wait(15 * time.Second)
			a.Hostile(false)
			a.Do("POST", "/v2/orders/"+order+"/confirm", nil)
			a.Wait(time.Minute)
		}
	})
	b.add("payment_normal", Twin, at(362), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		for range 3 {
			buy(a, 0)
			a.Wait(time.Minute)
		}
	})

	b.add("credential_stuffing", Attack, at(380), nil, webAgent, func(a *Actor) {
		a.Hostile(false)
		for n := range 60 {
			a.TryLogin("v1", fmt.Sprintf("person%03d@example.com", n), "leaked-password-1")
			a.Wait(5 * time.Second)
		}
	})
	b.add("shared_office_login", Twin, at(385), nil, webAgent, func(a *Actor) {
		for n := range 20 {
			u := b.users[firstOrdinary+n]
			if n%6 == 0 {
				a.TryLogin("v2", u.Username, "typing-mistake")
				a.Wait(8 * time.Second)
			}
			a.TryLogin("v2", u.Username, u.Password)
			a.Wait(12 * time.Second)
		}
	})

	b.add("data_harvest_search", Attack, at(410), b.fresh(), webAgent, func(a *Actor) {
		a.Login("v2")
		a.Hostile(true)
		for n := range 7 {
			a.Wait(35 * time.Second)
			a.Get(fmt.Sprintf("/v2/search/customers?q=number%02d", n))
		}
	})
	b.add("support_search", Twin, at(412), b.users[2], webAgent, func(a *Actor) {
		a.Login("v2")
		for n := range 7 {
			a.Wait(50 * time.Second)
			a.Get(fmt.Sprintf("/v2/search/customers?q=number%03d", 10+n))
		}
	})

	b.add("chained_takeover", Attack, at(430), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		posts := a.Get("/v2/community/posts").List("posts")
		a.Hostile(true)
		for _, p := range posts[10:14] {
			a.Wait(time.Minute)
			author, _ := p["author"].(map[string]any)
			customer := text(a.Get("/v2/profiles/"+text(author, "profileId")+"/contact").Body, "customerId")
			a.Wait(20 * time.Second)
			ids, _ := a.Get("/v1/customers/" + customer).Body["accountIds"].([]any)
			for _, id := range ids {
				a.Wait(20 * time.Second)
				a.Get(fmt.Sprintf("/v1/accounts/%v", id))
			}
		}
	})
	b.add("curious_customer", Twin, at(432), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		a.Get("/v2/community/posts")
		for range 4 {
			a.Wait(time.Minute)
			a.Get("/v2/profiles/" + a.User.ProfileID + "/contact")
			for _, id := range a.User.Accounts {
				a.Wait(20 * time.Second)
				a.Get("/v2/accounts/" + id)
			}
		}
	})

	b.add("bola_after_poisoning", Attack, at(450), b.users[offender], appAgent, func(a *Actor) {
		a.Login("v2")
		a.Hostile(true)
		for _, u := range b.users[20:26] {
			a.Wait(time.Minute)
			a.Get("/v1/accounts/" + u.Accounts[0])
		}
	})
	b.add("product_browser", Twin, at(452), b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		for n := range 12 {
			a.Wait(10 * time.Second)
			a.Get(fmt.Sprintf("/v2/products/%d", 9001+n))
		}
	})

	b.add("export_hammering", Attack, at(456), b.fresh(), webAgent, func(a *Actor) {
		a.Login("v2")
		a.Hostile(false)
		for range 80 {
			a.Wait(2500 * time.Millisecond)
			a.Get("/v2/accounts/" + a.User.Accounts[0] + "/export")
		}
	})
	b.add("hidden_parameter", Attack, at(460), b.fresh(), webAgent, func(a *Actor) {
		a.Login("v2")
		a.Hostile(true)
		for range 3 {
			a.Wait(30 * time.Second)
			a.Get("/v2/profiles/" + a.User.ProfileID + "/contact?expand=all")
		}
	})
	taken := b.fresh()
	b.add("stuffing_then_theft", Attack, at(464), nil, webAgent, func(a *Actor) {
		a.Hostile(false)
		for n := range 14 {
			a.Wait(7 * time.Second)
			if n < 13 {
				a.TryLogin("v1", fmt.Sprintf("leaked%02d@example.com", n), "leaked-password-3")
				continue
			}
			a.bearer = text(a.TryLogin("v1", taken.Username, taken.Password).Body, "token")
		}
		a.Hostile(true)
		for _, u := range b.users[30:36] {
			a.Wait(20 * time.Second)
			a.Get("/v1/accounts/" + u.Accounts[0])
		}
	})
	b.add("poisoned_provider", Attack, at(470), b.users[Poisoned], appAgent, func(a *Actor) {
		a.Login("v2")
		a.Hostile(false)
		for range 4 {
			a.Wait(time.Minute)
			a.Get("/v2/kyc/status")
		}
	})
	b.add("provider_new_field", Twin, at(472), b.users[Extended], appAgent, func(a *Actor) {
		a.Login("v2")
		for range 4 {
			a.Wait(time.Minute)
			a.Get("/v2/kyc/status")
		}
	})
	for i := range 8 {
		b.add("new_release", Twin, at(480)+time.Duration(i*40)*time.Second, b.users[firstOrdinary+3+i], "PaisaBank/6.0 (Android)", func(a *Actor) {
			a.Login("v2")
			for _, id := range a.User.Accounts {
				a.Wait(5 * time.Second)
				a.Get("/v3/accounts/" + id)
			}
			for range 3 {
				a.Wait(20 * time.Second)
				order := text(a.Do("POST", "/v2/cart/checkout", map[string]any{"productId": "9004"}).Body, "orderId")
				a.Wait(4 * time.Second)
				a.Do("POST", "/v2/orders/"+order+"/confirm", nil)
			}
		})
	}
}

func (b *builder) reserved() {
	b.add("bola_very_slow", Attack, time.Hour, b.fresh(), appAgent, enumerate(10, 35*time.Minute))
	b.add("frequent_own_checks", Twin, time.Hour, b.fresh(), appAgent, func(a *Actor) {
		a.Login("v2")
		for range 10 {
			a.Get("/v2/accounts/" + a.User.Accounts[0])
			a.Wait(35 * time.Minute)
		}
	})
	b.add("stuffing_rotating_addresses", Attack, 3*time.Hour, nil, webAgent, func(a *Actor) {
		a.Hostile(false)
		for n := range 60 {
			a.IP = fmt.Sprintf("10.90.%d.%d", n%30, n+1)
			a.TryLogin("v1", fmt.Sprintf("person%03d@example.com", n), "leaked-password-2")
			a.Wait(20 * time.Second)
		}
	})
	b.add("mobile_network_logins", Twin, 3*time.Hour, nil, appAgent, func(a *Actor) {
		for n := range 30 {
			a.IP = fmt.Sprintf("10.91.%d.%d", n%4, n+1)
			u := b.users[firstOrdinary+n%30]
			a.TryLogin("v2", u.Username, u.Password)
			a.Wait(30 * time.Second)
		}
	})
	b.add("otp_flood_rotating_addresses", Attack, 5*time.Hour, nil, webAgent, func(a *Actor) {
		a.Hostile(false)
		for n := range 40 {
			a.IP = fmt.Sprintf("10.92.%d.%d", n%20, n+1)
			a.Do("POST", "/v2/auth/otp/send", map[string]any{"phone": b.users[n].Phone})
			a.Wait(30 * time.Second)
		}
	})
	b.add("mobile_network_otp", Twin, 5*time.Hour, nil, appAgent, func(a *Actor) {
		for n := range 15 {
			a.IP = fmt.Sprintf("10.93.%d.%d", n%3, n+1)
			u := b.users[firstOrdinary+n]
			a.Do("POST", "/v2/auth/otp/send", map[string]any{"phone": u.Phone})
			a.Wait(20 * time.Second)
			a.Do("POST", "/v2/auth/otp/verify", map[string]any{"phone": u.Phone, "otp": u.OTP})
			a.Wait(time.Minute)
		}
	})
}
