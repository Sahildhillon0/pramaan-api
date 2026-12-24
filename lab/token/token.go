package token

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

type Claims struct {
	Subject string `json:"sub"`
	Role    string `json:"role"`
	// set after a second check, such as an OTP
	AuthTime int64 `json:"auth_time,omitempty"`
}

var errInvalid = errors.New("invalid token")

func sign(secret []byte, input string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func Issue(secret []byte, c Claims) string {
	body, _ := json.Marshal(c)
	input := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) +
		"." + base64.RawURLEncoding.EncodeToString(body)
	return input + "." + sign(secret, input)
}

func Verify(secret []byte, raw string) (Claims, error) {
	var c Claims
	parts := strings.Split(raw, ".")
	if len(secret) == 0 || len(parts) != 3 || !hmac.Equal([]byte(parts[2]), []byte(sign(secret, parts[0]+"."+parts[1]))) {
		return c, errInvalid
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(body, &c) != nil || c.Subject == "" {
		return Claims{}, errInvalid
	}
	return c, nil
}

func FromHeader(header string) (string, bool) {
	scheme, raw, ok := strings.Cut(strings.TrimSpace(header), " ")
	return strings.TrimSpace(raw), ok && strings.EqualFold(scheme, "Bearer")
}
