// vulnerable on purpose, local only
package paisabank

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"pramaan/lab/token"
)

const maxAttempts = 5

type order struct {
	owner, status string
	total         float64
}

type App struct {
	Mux    *http.ServeMux
	Egress string

	secret     []byte
	users      []*User
	byUsername map[string]*User
	byID       map[string]*User
	byPhone    map[string]*User
	byProfile  map[string]*User
	byCustomer map[string]*User
	byAccount  map[string]*User
	byStmt     map[string]*User

	mu         sync.Mutex
	orders     map[string]*order
	shares     map[string][]string
	loginFails map[string]int
	otpFails   map[string]int
	nextID     int
}

func New(users []*User, secret []byte) *App {
	a := &App{
		Mux: http.NewServeMux(), secret: secret, users: users,
		byUsername: map[string]*User{}, byID: map[string]*User{}, byPhone: map[string]*User{},
		byProfile: map[string]*User{}, byCustomer: map[string]*User{}, byAccount: map[string]*User{},
		byStmt: map[string]*User{}, orders: map[string]*order{}, shares: map[string][]string{},
		loginFails: map[string]int{}, otpFails: map[string]int{}, nextID: 800400001,
	}
	for _, u := range users {
		a.byUsername[u.Username], a.byID[u.ID], a.byPhone[u.Phone] = u, u, u
		a.byProfile[u.ProfileID], a.byCustomer[u.CustomerID] = u, u
		for _, id := range u.Accounts {
			a.byAccount[id] = u
		}
		for _, id := range u.Statements {
			a.byStmt[id] = u
		}
	}
	a.routes()
	return a
}

func (a *App) routes() {
	m := a.Mux
	m.HandleFunc("POST /v2/auth/login", a.login(true))
	m.HandleFunc("POST /v2/auth/otp/send", a.sendOTP)
	m.HandleFunc("POST /v2/auth/otp/verify", a.verifyOTP(true))
	m.HandleFunc("POST /v2/auth/step-up", a.auth(a.stepUp))
	m.HandleFunc("GET /v2/me/accounts", a.auth(a.myAccounts))
	m.HandleFunc("GET /v2/me/statements", a.auth(a.myStatements))
	m.HandleFunc("GET /v2/accounts/{id}", a.auth(a.account))
	m.HandleFunc("GET /v2/accounts/{id}/transactions", a.auth(a.transactions))
	m.HandleFunc("GET /v2/accounts/{id}/export", a.auth(a.exportAccount))
	m.HandleFunc("POST /v2/transfers", a.auth(a.transfer))
	m.HandleFunc("GET /v2/statements/{id}", a.auth(a.statement))
	m.HandleFunc("POST /v2/statements/{id}/share", a.auth(a.shareStatement))
	m.HandleFunc("GET /v2/products", a.products)
	m.HandleFunc("GET /v2/products/{id}", a.product)
	m.HandleFunc("POST /v2/cart/checkout", a.auth(a.checkout))
	m.HandleFunc("GET /v2/orders/{id}", a.auth(a.getOrder))
	m.HandleFunc("POST /v2/orders/{id}/pay", a.auth(a.payOrder))
	m.HandleFunc("POST /v2/orders/{id}/confirm", a.auth(a.confirmOrder))
	m.HandleFunc("POST /internal/coupon/apply", a.auth(a.applyCoupon))
	m.HandleFunc("GET /v2/community/posts", a.auth(a.posts))
	m.HandleFunc("GET /v2/profiles/{id}/contact", a.auth(a.contact))
	m.HandleFunc("GET /v2/support/accounts/{id}", a.auth(a.supportAccount))
	m.HandleFunc("GET /v2/search/customers", a.auth(a.searchCustomers))
	m.HandleFunc("GET /v2/admin/users", a.auth(a.listUsers))
	m.HandleFunc("POST /v2/devices/register", a.auth(a.registerDevice))
	m.HandleFunc("POST /v2/loans/apply", a.auth(a.applyLoan))
	m.HandleFunc("GET /v2/rates", a.rates)
	m.HandleFunc("GET /v2/kyc/status", a.auth(a.kycStatus))
	m.HandleFunc("GET /v3/accounts/{id}", a.auth(a.accountV3))
	m.HandleFunc("GET /partner/settlements", a.settlements)
	m.HandleFunc("POST /v1/auth/login", a.login(false))
	m.HandleFunc("POST /v1/auth/otp/verify", a.verifyOTP(false))
	m.HandleFunc("GET /v1/accounts/{id}", a.auth(a.accountV1))
	m.HandleFunc("GET /v1/customers/{id}", a.auth(a.customerV1))
	m.HandleFunc("GET /v1/statements/{id}", a.auth(a.statementV1))
}

type obj = map[string]any

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, status int, msg string) { reply(w, status, obj{"error": msg}) }

func read(r *http.Request) map[string]string {
	raw := obj{}
	_ = json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&raw)
	out := map[string]string{}
	for k, v := range raw {
		out[k] = fmt.Sprint(v)
	}
	return out
}

func (a *App) auth(next func(http.ResponseWriter, *http.Request, *User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, _ := token.FromHeader(r.Header.Get("Authorization"))
		claims, err := token.Verify(a.secret, raw)
		u := a.byID[claims.Subject]
		if err != nil || u == nil {
			fail(w, http.StatusUnauthorized, "sign in required")
			return
		}
		next(w, r, u)
	}
}

func (a *App) newID() string {
	a.nextID++
	return fmt.Sprint(a.nextID)
}

func (a *App) limited(fails map[string]int, key string, ok, enforce bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if enforce && fails[key] >= maxAttempts {
		return true
	}
	if ok {
		delete(fails, key)
	} else {
		fails[key]++
	}
	return false
}

func (a *App) login(lockout bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in := read(r)
		u := a.byUsername[in["username"]]
		ok := u != nil && u.Password == in["password"]
		if a.limited(a.loginFails, in["username"], ok, lockout) {
			fail(w, http.StatusLocked, "account temporarily locked")
			return
		}
		if !ok {
			fail(w, http.StatusUnauthorized, "wrong username or password")
			return
		}
		reply(w, http.StatusOK, obj{"token": token.Issue(a.secret, token.Claims{Subject: u.ID, Role: u.Role}), "userId": u.ID})
	}
}

func (a *App) sendOTP(w http.ResponseWriter, r *http.Request) {
	read(r)
	reply(w, http.StatusAccepted, obj{"sent": true})
}

func (a *App) verifyOTP(lockout bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in := read(r)
		u := a.byPhone[in["phone"]]
		ok := u != nil && u.OTP == in["otp"]
		if a.limited(a.otpFails, in["phone"], ok, lockout) {
			fail(w, http.StatusTooManyRequests, "too many attempts")
			return
		}
		if !ok {
			fail(w, http.StatusUnauthorized, "wrong code")
			return
		}
		reply(w, http.StatusOK, obj{"verified": true})
	}
}

func (a *App) stepUp(w http.ResponseWriter, r *http.Request, u *User) {
	ok := read(r)["otp"] == u.OTP
	if a.limited(a.otpFails, u.Phone, ok, true) {
		fail(w, http.StatusTooManyRequests, "too many attempts")
		return
	}
	if !ok {
		fail(w, http.StatusUnauthorized, "wrong code")
		return
	}
	reply(w, http.StatusOK, obj{"token": token.Issue(a.secret, token.Claims{Subject: u.ID, Role: u.Role, AuthTime: time.Now().Unix()})})
}

func accountView(id string) obj {
	return obj{"id": id, "type": "savings", "balance": 25000.5, "currency": "INR"}
}

func (a *App) myAccounts(w http.ResponseWriter, _ *http.Request, u *User) {
	list := []obj{}
	for _, id := range u.Accounts {
		list = append(list, accountView(id))
	}
	reply(w, http.StatusOK, obj{"accounts": list})
}

func (a *App) myStatements(w http.ResponseWriter, _ *http.Request, u *User) {
	list := []obj{}
	for _, id := range u.Statements {
		list = append(list, obj{"id": id, "period": "last-month"})
	}
	reply(w, http.StatusOK, obj{"statements": list})
}

func (a *App) owned(w http.ResponseWriter, r *http.Request, u *User) (string, bool) {
	id := r.PathValue("id")
	if a.byAccount[id] != u {
		fail(w, http.StatusForbidden, "not your account")
		return "", false
	}
	return id, true
}

func (a *App) account(w http.ResponseWriter, r *http.Request, u *User) {
	if id, ok := a.owned(w, r, u); ok {
		reply(w, http.StatusOK, accountView(id))
	}
}

func (a *App) accountV3(w http.ResponseWriter, r *http.Request, u *User) {
	if id, ok := a.owned(w, r, u); ok {
		v := accountView(id)
		v["nickname"], v["branch"] = "Everyday", obj{"city": "Pune"}
		reply(w, http.StatusOK, v)
	}
}

func (a *App) transactions(w http.ResponseWriter, r *http.Request, u *User) {
	if id, ok := a.owned(w, r, u); ok {
		reply(w, http.StatusOK, obj{"accountId": id, "transactions": []obj{{"amount": -250, "note": "groceries"}, {"amount": 9000, "note": "salary"}}})
	}
}

func (a *App) exportAccount(w http.ResponseWriter, r *http.Request, u *User) {
	if id, ok := a.owned(w, r, u); ok {
		reply(w, http.StatusOK, obj{"accountNo": id, "holder": u.Name, "pan": u.PAN, "card": u.Card, "rows": 2})
	}
}

func (a *App) transfer(w http.ResponseWriter, r *http.Request, u *User) {
	in := read(r)
	if a.byAccount[in["from"]] != u {
		fail(w, http.StatusForbidden, "not your account")
		return
	}
	if a.byAccount[in["to"]] == nil {
		fail(w, http.StatusUnprocessableEntity, "unknown payee")
		return
	}
	a.mu.Lock()
	id := a.newID()
	a.mu.Unlock()
	reply(w, http.StatusCreated, obj{"transferId": id, "status": "queued"})
}

func statementView(id string, owner *User) obj {
	return obj{"id": id, "accountNo": owner.Accounts[0], "closingBalance": 25000.5}
}

func (a *App) statement(w http.ResponseWriter, r *http.Request, u *User) {
	id := r.PathValue("id")
	owner := a.byStmt[id]
	a.mu.Lock()
	shared := slices.Contains(a.shares[id], u.ID)
	a.mu.Unlock()
	if owner == nil || (owner != u && !shared) {
		fail(w, http.StatusForbidden, "no access to this statement")
		return
	}
	reply(w, http.StatusOK, statementView(id, owner))
}

func (a *App) shareStatement(w http.ResponseWriter, r *http.Request, u *User) {
	id, in := r.PathValue("id"), read(r)
	other := a.byUsername[in["username"]]
	if a.byStmt[id] != u || other == nil {
		fail(w, http.StatusForbidden, "cannot share this statement")
		return
	}
	a.mu.Lock()
	a.shares[id] = append(a.shares[id], other.ID)
	a.mu.Unlock()
	reply(w, http.StatusCreated, obj{"shared": true})
}

func productView(i int) obj { return obj{"id": fmt.Sprint(9000 + i), "price": 499.0 + float64(i)*100} }

func (a *App) products(w http.ResponseWriter, _ *http.Request) {
	list := []obj{}
	for i := 1; i <= 12; i++ {
		list = append(list, productView(i))
	}
	reply(w, http.StatusOK, obj{"products": list})
}

func (a *App) product(w http.ResponseWriter, r *http.Request) {
	var n int
	if _, err := fmt.Sscan(r.PathValue("id"), &n); err != nil || n < 9001 || n > 9012 {
		fail(w, http.StatusNotFound, "no such product")
		return
	}
	reply(w, http.StatusOK, productView(n-9000))
}

func (a *App) checkout(w http.ResponseWriter, _ *http.Request, u *User) {
	a.mu.Lock()
	defer a.mu.Unlock()
	id := a.newID()
	a.orders[id] = &order{owner: u.ID, status: "created", total: 1000}
	reply(w, http.StatusCreated, obj{"orderId": id, "total": 1000, "status": "created"})
}

func (a *App) withOrder(w http.ResponseWriter, id string, u *User, change func(*order)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	o := a.orders[id]
	if o == nil || o.owner != u.ID {
		fail(w, http.StatusForbidden, "not your order")
		return
	}
	change(o)
	reply(w, http.StatusOK, obj{"orderId": id, "total": o.total, "status": o.status})
}

func (a *App) getOrder(w http.ResponseWriter, r *http.Request, u *User) {
	a.withOrder(w, r.PathValue("id"), u, func(*order) {})
}

func (a *App) payOrder(w http.ResponseWriter, r *http.Request, u *User) {
	a.withOrder(w, r.PathValue("id"), u, func(o *order) { o.status = "paid" })
}

func (a *App) confirmOrder(w http.ResponseWriter, r *http.Request, u *User) {
	a.withOrder(w, r.PathValue("id"), u, func(o *order) { o.status = "confirmed" })
}

func (a *App) applyCoupon(w http.ResponseWriter, r *http.Request, u *User) {
	in := read(r)
	a.withOrder(w, in["orderId"], u, func(o *order) { o.total *= 0.9 })
}

func (a *App) posts(w http.ResponseWriter, _ *http.Request, _ *User) {
	list := []obj{}
	for i, u := range a.users {
		if i%3 == 0 {
			list = append(list, obj{"title": "Savings tip", "author": obj{"name": u.Name, "profileId": u.ProfileID}})
		}
	}
	reply(w, http.StatusOK, obj{"posts": list})
}

func (a *App) contact(w http.ResponseWriter, r *http.Request, _ *User) {
	u := a.byProfile[r.PathValue("id")]
	if u == nil {
		fail(w, http.StatusNotFound, "no such profile")
		return
	}
	v := obj{"name": u.Name, "phone": u.Phone, "email": u.Username, "customerId": u.CustomerID}
	if r.URL.Query().Get("expand") == "all" {
		v["pan"], v["aadhaar"], v["card"] = u.PAN, u.Aadhaar, u.Card
	}
	reply(w, http.StatusOK, v)
}

func (a *App) supportAccount(w http.ResponseWriter, r *http.Request, u *User) {
	id := r.PathValue("id")
	owner := a.byAccount[id]
	if u.Role != "support" || owner == nil {
		fail(w, http.StatusForbidden, "support staff only")
		return
	}
	reply(w, http.StatusOK, obj{"id": id, "holder": owner.Name, "status": "active"})
}

func (a *App) searchCustomers(w http.ResponseWriter, r *http.Request, _ *User) {
	q, list := strings.ToLower(r.URL.Query().Get("q")), []obj{}
	for _, u := range a.users {
		if q != "" && strings.Contains(strings.ToLower(u.Name), q) {
			list = append(list, obj{"customerId": u.CustomerID, "name": u.Name, "pan": u.PAN, "aadhaar": u.Aadhaar, "phone": u.Phone})
		}
	}
	reply(w, http.StatusOK, obj{"results": list})
}

func (a *App) listUsers(w http.ResponseWriter, _ *http.Request, _ *User) {
	list := []obj{}
	for _, u := range a.users {
		list = append(list, obj{"userId": u.ID, "username": u.Username, "role": u.Role})
	}
	reply(w, http.StatusOK, obj{"users": list})
}

func (a *App) registerDevice(w http.ResponseWriter, r *http.Request, _ *User) {
	read(r)
	reply(w, http.StatusCreated, obj{"registered": true})
}

func (a *App) applyLoan(w http.ResponseWriter, r *http.Request, _ *User) {
	read(r)
	reply(w, http.StatusAccepted, obj{"status": "received"})
}

func (a *App) rates(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Deprecation", "true")
	reply(w, http.StatusOK, obj{"savings": 3.5, "fixed": 7.1})
}

func (a *App) settlements(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-API-Key") != PartnerKey {
		fail(w, http.StatusUnauthorized, "unknown partner")
		return
	}
	reply(w, http.StatusOK, obj{"batchId": "610500001", "count": 42})
}

func sunset(w http.ResponseWriter) {
	w.Header().Set("Sunset", "Mon, 30 Jun 2025 23:59:59 GMT")
}

func (a *App) accountV1(w http.ResponseWriter, r *http.Request, _ *User) {
	sunset(w)
	id := r.PathValue("id")
	owner := a.byAccount[id]
	if owner == nil {
		fail(w, http.StatusNotFound, "no such account")
		return
	}
	v := accountView(id)
	v["pan"], v["holder"] = owner.PAN, owner.Name
	reply(w, http.StatusOK, v)
}

func (a *App) customerV1(w http.ResponseWriter, r *http.Request, _ *User) {
	sunset(w)
	u := a.byCustomer[r.PathValue("id")]
	if u == nil {
		fail(w, http.StatusNotFound, "no such customer")
		return
	}
	reply(w, http.StatusOK, obj{"customerId": u.CustomerID, "name": u.Name, "pan": u.PAN, "aadhaar": u.Aadhaar, "accountIds": u.Accounts})
}

func (a *App) statementV1(w http.ResponseWriter, r *http.Request, _ *User) {
	id := r.PathValue("id")
	owner := a.byStmt[id]
	if owner == nil {
		fail(w, http.StatusNotFound, "no such statement")
		return
	}
	reply(w, http.StatusOK, statementView(id, owner))
}
