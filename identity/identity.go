package identity

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"pramaan/lab/token"
)

type Claims struct {
	Subject, Role string
	AuthTime      int64
}

type Verifier interface {
	Verify(raw string) (Claims, error)
}

type Shared []byte

func (s Shared) Verify(raw string) (Claims, error) {
	c, err := token.Verify(s, raw)
	return Claims(c), err
}

type KeySet map[string]*rsa.PublicKey

var errInvalid = errors.New("invalid token")

func ParseKeySet(data []byte) (KeySet, error) {
	var file struct {
		Keys []struct{ Kty, Kid, N, E string }
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	set := KeySet{}
	for _, k := range file.Keys {
		n, errN := base64.RawURLEncoding.DecodeString(k.N)
		e, errE := base64.RawURLEncoding.DecodeString(k.E)
		if k.Kty != "RSA" || errN != nil || errE != nil || len(n) < 256 || len(e) == 0 || len(e) > 4 {
			continue
		}
		set[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("no usable RSA keys")
	}
	return set, nil
}

func (k KeySet) Verify(raw string) (Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Claims{}, errInvalid
	}
	var head struct{ Alg, Kid string }
	var body struct {
		Sub  string
		Role string
		Exp  float64
		Auth float64 `json:"auth_time"`
	}
	for i, into := range []any{&head, &body} {
		data, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil || json.Unmarshal(data, into) != nil {
			return Claims{}, errInvalid
		}
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	key := k[head.Kid]
	if head.Kid == "" && len(k) == 1 {
		for _, only := range k {
			key = only
		}
	}
	if err != nil || key == nil || head.Alg != "RS256" || body.Sub == "" {
		return Claims{}, errInvalid
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) != nil {
		return Claims{}, errInvalid
	}
	if body.Exp == 0 || time.Now().After(time.Unix(int64(body.Exp), 0)) {
		return Claims{}, errInvalid
	}
	return Claims{Subject: body.Sub, Role: body.Role, AuthTime: int64(body.Auth)}, nil
}

// for recorded traffic only: the app already checked these tokens, and no key is at hand
type Recorded struct{}

func (Recorded) Verify(raw string) (Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		if len(raw) < 16 {
			return Claims{}, errInvalid
		}
		return Claims{Subject: "token:" + raw}, nil
	}
	var body struct {
		Sub  any
		Role string
		Auth float64 `json:"auth_time"`
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil || json.Unmarshal(data, &body) != nil || body.Sub == nil || body.Sub == "" {
		return Claims{}, errInvalid
	}
	return Claims{Subject: fmt.Sprint(body.Sub), Role: body.Role, AuthTime: int64(body.Auth)}, nil
}
