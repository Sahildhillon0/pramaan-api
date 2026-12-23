package identity

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"
	"time"

	"pramaan/lab/token"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func issue(t *testing.T, key *rsa.PrivateKey, alg, kid string, exp time.Time) string {
	t.Helper()
	input := b64(fmt.Appendf(nil, `{"alg":%q,"kid":%q}`, alg, kid)) + "." + b64(fmt.Appendf(nil, `{"sub":"u1","role":"user","exp":%d}`, exp.Unix()))
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64(signature)
}

func TestKeySet(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	modulus := key.N.Bytes()
	data, _ := json.Marshal(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "kid": "a", "n": b64(modulus), "e": b64(big.NewInt(int64(key.E)).Bytes())}}})
	set, err := ParseKeySet(data)
	if err != nil {
		t.Fatal(err)
	}
	later, before := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	if c, err := set.Verify(issue(t, key, "RS256", "a", later)); err != nil || c != (Claims{Subject: "u1", Role: "user"}) {
		t.Fatalf("valid token refused: %v", err)
	}
	if _, err := set.Verify(issue(t, key, "RS256", "", later)); err != nil {
		t.Fatal("a token without a key ID was refused, crAPI sends these")
	}
	for name, raw := range map[string]string{
		"no kid, other key": issue(t, other, "RS256", "", later),
		"expired":           issue(t, key, "RS256", "a", before),
		"other key":         issue(t, other, "RS256", "a", later),
		"unknown kid":       issue(t, key, "RS256", "b", later),
		"other alg":         issue(t, key, "none", "a", later),
		"alg confusion":     token.Issue(modulus, token.Claims{Subject: "u1"}),
		"not a token":       "a.b.c",
		"missing pieces":    "abc",
	} {
		if _, err := set.Verify(raw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
