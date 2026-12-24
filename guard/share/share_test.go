package share

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pramaan/guard"
)

type rig struct {
	t      *testing.T
	folder string
	link   *Link
}

func newRig(t *testing.T) *rig {
	r := &rig{t: t, folder: t.TempDir()}
	r.write("models/m-aaaa.json", `{"version":"m-aaaa"}`)
	r.write("models/m-bbbb.json", `{"version":"m-bbbb"}`)
	r.write("models/m-cccc.json", `{"version":"m-aaaa"}`)
	engine := guard.New(guard.Model{Version: "m-aaaa"})
	r.link = &Link{Engine: engine, Enforcer: guard.NewEnforcer(engine), File: filepath.Join(r.folder, "control.json"), Models: filepath.Join(r.folder, "models"), KillFile: filepath.Join(r.folder, "KILL")}
	return r
}

func (r *rig) write(name, text string) {
	r.t.Helper()
	path := filepath.Join(r.folder, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) policy(text string) (kill bool, version int) {
	r.t.Helper()
	r.write("control.json", text)
	r.link.once(context.Background())
	kill, _, version = r.link.Enforcer.Mode()
	return kill, version
}

func TestBadPolicyKeepsTheLastGoodOne(t *testing.T) {
	r := newRig(t)
	if _, v := r.policy(`{"seq":1,"policy":{"version":1}}`); v != 1 {
		t.Fatalf("version %d", v)
	}
	if kill, v := r.policy(`{"seq":2,"kill":true,"policy":{"version":2,"per_minute":-1}}`); v != 1 || !kill || r.link.refused == "" {
		t.Errorf("version %d, kill %v, problem %q", v, kill, r.link.refused)
	}
	if kill, v := r.policy(`{"seq":3,"policy":{"version":3}}`); v != 3 || kill || r.link.refused != "" {
		t.Errorf("version %d, kill %v, problem %q", v, kill, r.link.refused)
	}
	if _, v := r.policy(`{"seq":4,`); v != 3 {
		t.Errorf("half a message gave version %d", v)
	}
	r.policy(`{"seq":5,"kill":true,"policy":{"version":3}}`)
	if kill, _ := r.policy(`{"seq":6,`); !kill {
		t.Error("half a message turned the kill switch off")
	}
}

func TestModelsAreChecked(t *testing.T) {
	r := newRig(t)
	for _, bad := range []string{"m-dddd", "m-cccc", "../m-bbbb", "m-aaaa/../m-bbbb"} {
		if _, v := r.policy(`{"policy":{"version":9,"model":"` + bad + `"}}`); v == 9 || r.link.Engine.Version() != "m-aaaa" {
			t.Errorf("%s was accepted", bad)
		}
	}
	if _, v := r.policy(`{"policy":{"version":2,"model":"m-bbbb"}}`); v != 2 || r.link.Engine.Version() != "m-bbbb" {
		t.Errorf("version %d, model %s", v, r.link.Engine.Version())
	}
}

func TestKillFile(t *testing.T) {
	r := newRig(t)
	r.policy(`{"policy":{"version":1}}`)
	r.write("KILL", "")
	if kill, _ := r.policy(`{"seq":2,"policy":{"version":1}}`); !kill {
		t.Error("the kill file was ignored")
	}
	_ = os.Remove(r.link.KillFile)
	if kill, _ := r.policy(`{"seq":3,"policy":{"version":1}}`); kill {
		t.Error("still off after the kill file was removed")
	}
}

func TestRecentKeepsOneDay(t *testing.T) {
	r := newRig(t)
	path := filepath.Join(r.folder, "events.jsonl")
	if got, err := Recent(path); got != nil || err != nil {
		t.Errorf("no log: %v %v", got, err)
	}
	line := func(id, at string) string { return `{"request_id":"` + id + `","time":"` + at + `"}` }
	r.write("events.jsonl", strings.Join([]string{line("old", "2026-01-01T00:00:00Z"), "not json", line("a", "2026-01-02T12:00:00Z"), line("b", "2026-01-03T11:00:00Z"), `{"request_id":"half`}, "\n"))
	got, err := Recent(path)
	if err != nil || len(got) != 2 || got[0].RequestID != "a" || got[1].RequestID != "b" {
		t.Errorf("%d events, %v", len(got), err)
	}
}
