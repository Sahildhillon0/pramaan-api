package privacy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	DomainObject   = "obj"
	DomainIdentity = "identity"
	DomainSource   = "source"
	DomainClient   = "client"
)

const (
	pseudonymLength = 22
	minKeyBytes     = 32
)

type Pseudonymiser struct {
	version string
	key     []byte
}

func New(version string, key []byte) (*Pseudonymiser, error) {
	if len(key) < minKeyBytes {
		return nil, fmt.Errorf("pseudonym key must be at least %d bytes", minKeyBytes)
	}
	if version == "" || strings.ContainsAny(version, ". \t\r\n") {
		return nil, errors.New("key version must be non-empty, without dots or spaces")
	}
	return &Pseudonymiser{version: version, key: append([]byte(nil), key...)}, nil
}

func (p *Pseudonymiser) Pseudonym(domain, value string) string {
	mac := hmac.New(sha256.New, p.key)
	mac.Write([]byte(domain))
	mac.Write([]byte{0})
	// ascii trim only, must match python
	mac.Write([]byte(strings.Trim(value, " \t\r\n")))
	return p.version + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))[:pseudonymLength]
}

func LoadOrCreateKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		key, err := hex.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("%s does not contain a hex key", path)
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, minKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return key, os.WriteFile(path, []byte(hex.EncodeToString(key)+"\n"), 0o600)
}
