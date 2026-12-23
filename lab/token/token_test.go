package token

import "testing"

func TestVerify(t *testing.T) {
	good, c := []byte("secret"), Claims{Subject: "u1", Role: "customer"}
	if got, err := Verify(good, Issue(good, c)); err != nil || got != c {
		t.Fatalf("valid token refused: %v", err)
	}
	if _, err := Verify([]byte("other"), Issue(good, c)); err == nil {
		t.Error("wrong key accepted")
	}
	if _, err := Verify(nil, Issue(nil, c)); err == nil {
		t.Error("empty key accepted")
	}
}
