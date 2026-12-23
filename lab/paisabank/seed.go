package paisabank

import (
	"fmt"
	"math/rand/v2"

	"pramaan/sensitive"
)

type User struct {
	ID, Username, Password, Role, Name, Nick string
	Phone, PAN, Aadhaar, Card, OTP           string
	ProfileID, CustomerID                    string
	Accounts, Statements                     []string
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
			Aadhaar:    sensitive.WithCheckDigit(fmt.Sprintf("9999%07d", rng.IntN(10000000)), sensitive.Verhoeff),
			Card:       sensitive.WithCheckDigit(fmt.Sprintf("411111%09d", rng.IntN(1000000000)), sensitive.Luhn),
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
	nicks := rand.New(rand.NewPCG(seed, 0x6e69636b))
	for _, u := range users {
		b := make([]byte, 9)
		for i := range b {
			b[i] = byte('a' + nicks.IntN(26))
		}
		u.Nick = string(b)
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
