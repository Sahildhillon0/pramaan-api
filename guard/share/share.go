package share

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"pramaan/guard"
	"pramaan/lab/capture"

	"github.com/redis/go-redis/v9"
)

const (
	controlKey = "pramaan:control"
	actionsKey = "pramaan:actions"
	guardKey   = "pramaan:guard:"
	keep       = 100000
	maxPending = 10000
	maxRestore = 500000
	day        = 24 * time.Hour
)

type Status struct {
	Name     string `json:"name"`
	Time     string `json:"time"`
	Model    string `json:"model"`
	Policy   int    `json:"policy"`
	Kill     bool   `json:"kill"`
	Seq      int64  `json:"seq"`
	Actions  int    `json:"active_actions"`
	Written  int64  `json:"written"`
	Lost     int64  `json:"lost"`
	Problem  string `json:"problem,omitempty"`
	Enforced int    `json:"enforced_routes"`
}

type Link struct {
	Engine   *guard.Engine
	Enforcer *guard.Enforcer
	Redis    *redis.Client
	File     string
	Models   string
	KillFile string
	Name     string
	Counts   func() (written, lost int64)

	pending chan guard.Action
	unsent  []guard.Action
	last    string
	good    guard.Control
	seen    string
	refused string
	killed  bool
	problem string
}

func (l *Link) Start(ctx context.Context) {
	l.pending, l.last = make(chan guard.Action, maxPending), "0"
	l.Enforcer.Name = l.Name
	l.Enforcer.Publish = func(a guard.Action) {
		select {
		case l.pending <- a:
		default:
			log.Printf("guard: ALERT action %s was not shared", a.ID)
		}
	}
	l.once(ctx)
	go func() {
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				l.once(ctx)
			}
		}
	}()
}

func (l *Link) once(ctx context.Context) {
	err := l.pull(ctx)
	if l.Redis != nil {
		l.Enforcer.Degraded(err != nil)
	}
	problem := l.refused
	if err != nil {
		problem = "shared store not reachable, no new blocks"
	}
	if problem != l.problem {
		if problem != "" {
			log.Print("guard: ALERT ", problem)
		} else {
			log.Print("guard: back to normal")
		}
		l.problem = problem
	}
	if _, err := os.Stat(l.KillFile); l.KillFile != "" && (err == nil) != l.killed {
		l.killed = err == nil
		log.Printf("guard: ALERT kill file present: %v", l.killed)
		l.apply(l.good)
	}
}

func (l *Link) pull(ctx context.Context) error {
	var data []byte
	var err error
	if l.Redis == nil {
		if l.File == "" {
			return nil
		}
		if data, err = os.ReadFile(l.File); err != nil {
			return err
		}
	} else {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if data, err = l.Redis.Get(ctx, controlKey).Bytes(); err != nil && !errors.Is(err, redis.Nil) {
			return err
		}
	}
	if text := string(data); text != "" && text != l.seen {
		l.seen = text
		l.accept(data)
	}
	if l.Redis == nil {
		return nil
	}
	return l.trade(ctx)
}

var reVersion = regexp.MustCompile(`^m-[0-9a-f]{4,64}$`)

func (l *Link) accept(data []byte) {
	var c guard.Control
	err := json.Unmarshal(data, &c)
	readable := err == nil
	if err == nil {
		err = c.Check()
	}
	if want := c.Policy.Model; err == nil && want != "" && want != l.Engine.Version() {
		err = l.load(want)
	}
	l.refused = ""
	if err != nil {
		// a kill switch must work even if the rest of the message is bad
		l.refused = "policy refused, the last good one stays: " + err.Error()
		if readable {
			l.good.Kill, l.good.Seq = c.Kill, c.Seq
		}
		c = l.good
	}
	l.apply(c)
}

func (l *Link) load(version string) error {
	if !reVersion.MatchString(version) {
		return errors.New("bad model version")
	}
	m, err := guard.LoadModel(filepath.Join(l.Models, version+".json"))
	if err != nil {
		return errors.New("model " + version + " cannot be loaded")
	}
	if m.Version != version {
		return errors.New("model file does not match its version")
	}
	l.Engine.Swap(m)
	log.Printf("guard: now using model %s", version)
	return nil
}

func (l *Link) apply(c guard.Control) {
	l.good = c
	c.Kill = c.Kill || l.killed
	if err := l.Enforcer.Set(c); err != nil {
		log.Print("guard: ALERT ", err)
	}
}

func (l *Link) trade(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	for len(l.pending) > 0 && len(l.unsent) < maxPending {
		l.unsent = append(l.unsent, <-l.pending)
	}
	for len(l.unsent) > 0 {
		data, _ := json.Marshal(l.unsent[0])
		if err := l.Redis.XAdd(ctx, &redis.XAddArgs{Stream: actionsKey, MaxLen: keep, Approx: true, Values: []any{"action", data}}).Err(); err != nil {
			return err
		}
		l.unsent = l.unsent[1:]
	}
	for {
		streams, err := l.Redis.XRead(ctx, &redis.XReadArgs{Streams: []string{actionsKey, l.last}, Count: 1000, Block: -1}).Result()
		if errors.Is(err, redis.Nil) || err == nil && len(streams) == 0 {
			break
		}
		if err != nil {
			return err
		}
		for _, m := range streams[0].Messages {
			l.last = m.ID
			text, _ := m.Values["action"].(string)
			var a guard.Action
			if json.Unmarshal([]byte(text), &a) == nil && a.ID != "" {
				l.Enforcer.Add(a)
			}
		}
	}
	s := Status{Name: l.Name, Time: time.Now().UTC().Format(time.RFC3339), Model: l.Engine.Version(), Seq: l.Enforcer.Seq(), Actions: l.Enforcer.Active(time.Now()), Problem: l.refused}
	s.Kill, s.Enforced, s.Policy = l.Enforcer.Mode()
	if l.Counts != nil {
		s.Written, s.Lost = l.Counts()
	}
	data, _ := json.Marshal(s)
	return l.Redis.Set(ctx, guardKey+l.Name, data, 5*time.Second).Err()
}

// the guard's own log rebuilds what it knew before a restart
func Recent(path string) ([]*capture.Event, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info, err := file.Stat(); err == nil && info.Size() > maxRestore*1000 {
		_, _ = file.Seek(-maxRestore*1000, io.SeekEnd)
	}
	var out []*capture.Event
	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 16<<20)
	for lines.Scan() {
		e := &capture.Event{}
		if json.Unmarshal(lines.Bytes(), e) == nil && e.RequestID != "" {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil, lines.Err()
	}
	end, _ := time.Parse(time.RFC3339Nano, out[len(out)-1].Time)
	for i, e := range out {
		if at, err := time.Parse(time.RFC3339Nano, e.Time); err == nil && end.Sub(at) <= day {
			return out[i:], lines.Err()
		}
	}
	return nil, lines.Err()
}
