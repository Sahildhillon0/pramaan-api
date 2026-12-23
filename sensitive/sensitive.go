package sensitive

import (
	"regexp"
	"strings"
)

var (
	rePAN     = regexp.MustCompile(`^[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]$`)
	reIFSC    = regexp.MustCompile(`^[A-Z]{4}0[A-Z0-9]{6}$`)
	reEmail   = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$`)
	reUPI     = regexp.MustCompile(`^[\w.-]{2,}@[a-z]{2,}$`)
	reDigits  = regexp.MustCompile(`^\+?\d{9,19}$`)
	reAccount = regexp.MustCompile(`(?i)acc(oun)?ts?(\[\]\.|\.|_)?(id|no|num|number)?s?(\[\])?$`)
	rePhone   = regexp.MustCompile(`(?i)(phone|mobile|msisdn)`)
	separator = strings.NewReplacer(" ", "", "-", "")
)

func Detect(name, value string) string {
	switch {
	case rePAN.MatchString(value):
		return "pan"
	case reIFSC.MatchString(value):
		return "ifsc"
	case reEmail.MatchString(value):
		return "email"
	case reUPI.MatchString(value):
		return "upi"
	}
	digits := separator.Replace(value)
	if !reDigits.MatchString(digits) {
		return ""
	}
	bare := strings.TrimPrefix(digits, "+")
	switch {
	case rePhone.MatchString(name) && len(bare) >= 10 && len(bare) <= 13:
		return "phone"
	case reAccount.MatchString(name) && len(bare) <= 18:
		return "account"
	case len(bare) == 12 && bare[0] >= '2' && Verhoeff(bare):
		return "aadhaar"
	case len(bare) >= 13 && bare[0] >= '3' && bare[0] <= '6' && Luhn(bare):
		return "card"
	}
	return ""
}

func Luhn(s string) bool {
	sum := 0
	for i := range len(s) {
		d := int(s[len(s)-1-i] - '0')
		if i%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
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
		return 5 + (a-b)%5
	default:
		return (a - b + 5) % 5
	}
}

func Verhoeff(s string) bool {
	c := 0
	for i := range len(s) {
		c = dihedral(c, verhoeffPerm[i%8][int(s[len(s)-1-i]-'0')])
	}
	return c == 0
}

func WithCheckDigit(s string, valid func(string) bool) string {
	for d := '0'; d <= '9'; d++ {
		if valid(s + string(d)) {
			return s + string(d)
		}
	}
	panic("no check digit")
}
