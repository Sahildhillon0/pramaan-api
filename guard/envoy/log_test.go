package envoy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenLogRemovesHalfALine(t *testing.T) {
	for name, c := range map[string][2]string{"half": {"{1}\n{2", "{1}\n{3}\n"}, "whole": {"{1}\n", "{1}\n{3}\n"}, "only half": {"{1", "{3}\n"}, "empty": {"", "{3}\n"}} {
		path := filepath.Join(t.TempDir(), "a", "log.jsonl")
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		_ = os.WriteFile(path, []byte(c[0]), 0o600)
		file, err := OpenLog(path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = file.WriteString("{3}\n")
		_ = file.Close()
		if got, _ := os.ReadFile(path); string(got) != c[1] {
			t.Errorf("%s: %q", name, got)
		}
	}
}
