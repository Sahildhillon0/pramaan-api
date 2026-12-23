package paisabank

import (
	"fmt"
	"math/rand/v2"
)

type User struct {
	ID, Username, Password, Role, Name string
	Phone, PAN, Aadhaar, Card, OTP     string
	ProfileID, CustomerID              string
	Accounts, Statements               []string
}

const PartnerKey = "lab-partner-key-7Qm2"

func Seed(n int, seed uint64) []*User {
	rng := rand.New(rand.NewPCG(seed, 0x5061697361))
	users := make([]*User, 0, n)
	nextAccount := 500100001001
	for i := range n {
		role := "customer"
		switch {
		case i == 0:
			role = "admin"
		case i <= 2:
			role = "support"
		}
		u := &User{
			ID:         fmt.Sprintf("usr-%s", hex(rng, 8)),
			Username:   fmt.Sprintf("person%03d@example.com", i),
			Password:   fmt.Sprintf("Lab-pass-%s", hex(rng, 10)),
			Role:       role,
			Name:       fmt.Sprintf("Labperson Number%03d", i),
			Phone:      fmt.Sprintf("+91000%07d", 1000000+rng.IntN(8999999)),
			PAN:        fmt.Sprintf("ZZ%cP%c%04d%c", letter(rng), letter(rng), 1000+rng.IntN(9000), letter(rng)),
			Aadhaar:    withVerhoeff(fmt.Sprintf("9999%07d", rng.IntN(10000000))),
			Card:       withLuhn(fmt.Sprintf("411111%09d", rng.IntN(1000000000))),
			OTP:        fmt.Sprintf("%06d", 100000+rng.IntN(900000)),
			ProfileID:  fmt.Sprintf("%s-%s-4%s-a%s-%s", hex(rng, 8), hex(rng, 4), hex(rng, 3), hex(rng, 3), hex(rng, 12)),
			CustomerID: fmt.Sprintf("%d", 300200001+i),
			Statements: []string{fmt.Sprintf("%d", 700300001+i)},
		}
		for range 1 + rng.IntN(2) {
			u.Accounts = append(u.Accounts, fmt.Sprintf("%d", nextAccount))
			nextAccount++
		}
		users = append(users, u)
	}
	return users
}

func letter(rng *rand.Rand) rune { return rune('A' + rng.IntN(26)) }

func hex(rng *rand.Rand, n int) string {
	const digits = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = digits[rng.IntN(16)]
	}
	return string(b)
}

func withLuhn(s string) string {
	sum := 0
	for i := range len(s) {
		d := int(s[len(s)-1-i] - '0')
		if i%2 == 0 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return s + string(rune('0'+(10-sum%10)%10))
}

var verhoeffPerm = [8][10]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
	{5, 8, 0, 3, 7, 9, 6, 1, 4, 2}, {8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
	{9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
	{2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
}

func dihedral(a, b int) int {
	switch {
	case a < 5 && b < 5:
		return (a + b) % 5
	case a < 5:
		return 5 + (a+b-5)%5
	case b < 5:
		return 5 + (a-5-b+5)%5
	default:
		return (a - b + 5) % 5
	}
}

func verhoeffSum(s string) int {
	c := 0
	for i := range len(s) {
		c = dihedral(c, verhoeffPerm[i%8][int(s[len(s)-1-i]-'0')])
	}
	return c
}

func withVerhoeff(s string) string {
	for d := '0'; d <= '9'; d++ {
		if verhoeffSum(s+string(d)) == 0 {
			return s + string(d)
		}
	}
	panic("no Verhoeff check digit")
}
