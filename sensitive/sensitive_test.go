package sensitive

import "testing"

func TestDetect(t *testing.T) {
	for _, c := range []struct{ name, value, want string }{
		{"pan", "ABCPE1234F", "pan"},
		{"pan", "ABCDE1234F", ""},
		{"ref", "HDFC0001234", "ifsc"},
		{"contact", "ravi@example.com", "email"},
		{"payTo", "ravi@okbank", "upi"},
		{"card", "4111 1111 1111 1111", "card"},
		{"card", "4111 1111 1111 1112", ""},
		{"aadhaar", "9999 4105 7058", "aadhaar"},
		{"aadhaar", "9999 4105 7059", ""},
		{"phone", "+910001234567", "phone"},
		{"ref", "+910001234567", ""},
		{"accounts[].id", "500100001001", "account"},
		{"accountNo", "500100001001", "account"},
		{"accountIds[]", "500100001001", "account"},
		{"discount", "500100001001", ""},
		{"balance", "25000.5", ""},
	} {
		if got := Detect(c.name, c.value); got != c.want {
			t.Errorf("%s=%s: got %q, want %q", c.name, c.value, got, c.want)
		}
	}
}

func TestCheckDigits(t *testing.T) {
	if got := WithCheckDigit("236", Verhoeff); got != "2363" {
		t.Errorf("verhoeff: %s", got)
	}
	if got := WithCheckDigit("411111111111111", Luhn); got != "4111111111111111" {
		t.Errorf("luhn: %s", got)
	}
}
