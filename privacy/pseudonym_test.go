package privacy

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSharedVectors(t *testing.T) {
	data, err := os.ReadFile("vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Version string `json:"version"`
		KeyHex  string `json:"test_key_hex"`
		Vectors []struct{ Domain, Value, Expected string }
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	key, _ := hex.DecodeString(file.KeyHex)
	p, err := New(file.Version, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range file.Vectors {
		if got := p.Pseudonym(v.Domain, v.Value); got != v.Expected {
			t.Errorf("%s/%q: got %s, want %s", v.Domain, v.Value, got, v.Expected)
		}
	}
}

func TestShortKeyRejected(t *testing.T) {
	if _, err := New("k1", []byte("short")); err == nil {
		t.Fatal("expected an error")
	}
}

func TestKeyChangesPseudonym(t *testing.T) {
	a, _ := New("k1", bytes.Repeat([]byte{1}, 32))
	b, _ := New("k1", bytes.Repeat([]byte{2}, 32))
	if a.Pseudonym(DomainObject, "1001") == b.Pseudonym(DomainObject, "1001") {
		t.Fatal("different keys gave the same pseudonym")
	}
}

func TestLoadOrCreateKeyIsStable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "hmac.key")
	first, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreateKey(path)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("key changed between loads: %v", err)
	}
}
