package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"pramaan/guard"
	"pramaan/guard/envoy"
	"pramaan/guard/share"
	"pramaan/identity"
	"pramaan/lab/capture"
	"pramaan/privacy"

	proc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
)

type options struct {
	listen, model, vocab, rewrites, key, jwks, shared, partners, out, host string
	control, models, redis, secret, kill, name                             string
	labTime                                                                bool
	hops, queue                                                            int
}

func main() {
	log.SetFlags(0)
	var o options
	flag.StringVar(&o.listen, "listen", "127.0.0.1:9002", "address Envoy connects to")
	flag.StringVar(&o.model, "model", "", "ownership model")
	flag.StringVar(&o.rewrites, "rewrites", "", "JSON list of public paths that the gateway renames")
	flag.StringVar(&o.vocab, "vocab", "", "JSON list of path words known from code and specs")
	flag.StringVar(&o.key, "key", ".lab/hmac.key", "pseudonym key file")
	flag.StringVar(&o.jwks, "jwks", "", "public keys for RS256 tokens")
	flag.StringVar(&o.shared, "shared-key", "", "key file for HS256 tokens")
	flag.StringVar(&o.partners, "partners", "", "JSON file of partner API keys and names")
	flag.StringVar(&o.out, "out", "runs/live", "output folder")
	flag.StringVar(&o.host, "host", "", "host name written to events, default is the request's")
	flag.StringVar(&o.control, "control", "", "policy file, used without Redis")
	flag.StringVar(&o.models, "models", "", "folder of model versions a policy may select")
	flag.StringVar(&o.redis, "redis", "", "address of the shared store")
	flag.StringVar(&o.secret, "redis-password", "", "file with the shared store's password")
	flag.StringVar(&o.kill, "kill-file", "", "while this file exists, nothing is enforced")
	flag.StringVar(&o.name, "name", "guard-1", "name shown on the dashboard")
	flag.BoolVar(&o.labTime, "lab-time", false, "trust X-Lab-Time, lab only")
	flag.IntVar(&o.hops, "trusted-hops", 0, "trusted proxies in front of Envoy")
	flag.IntVar(&o.queue, "queue", 20000, "decisions held in memory while the disk catches up")
	flag.Parse()
	if err := run(o); err != nil {
		log.Fatal("guard: ", err)
	}
}

func verifier(o options) (identity.Verifier, error) {
	switch {
	case o.jwks != "":
		data, err := os.ReadFile(o.jwks)
		if err != nil {
			return nil, err
		}
		return identity.ParseKeySet(data)
	case o.shared != "":
		data, err := os.ReadFile(o.shared)
		if err == nil && len(data) < 32 {
			err = fmt.Errorf("%s: key is too short", o.shared)
		}
		return identity.Shared(data), err
	}
	log.Print("guard: no token key given, every user stays unverified")
	return nil, nil
}

func run(o options) error {
	model, err := guard.LoadModel(o.model)
	if err != nil {
		return err
	}
	if _, err := os.Stat(o.key); err != nil {
		return err
	}
	key, err := privacy.LoadOrCreateKey(o.key)
	if err != nil {
		return err
	}
	pseudonyms, err := privacy.New("k1", key)
	if err != nil {
		return err
	}
	tokens, err := verifier(o)
	if err != nil {
		return err
	}
	partners := map[string]string{}
	if o.partners != "" {
		data, err := os.ReadFile(o.partners)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &partners); err != nil {
			return fmt.Errorf("%s: %w", o.partners, err)
		}
	}
	rewrites, err := capture.LoadRewrites(o.rewrites)
	if err != nil {
		return err
	}
	known, err := capture.LoadVocabulary(o.vocab)
	if err != nil {
		return err
	}
	var files [5]*os.File
	for i, name := range []string{"input/events.jsonl", "input/words.jsonl", "output/decisions.jsonl", "input/outbound.jsonl", "output/outbound.jsonl"} {
		if files[i], err = envoy.OpenLog(filepath.Join(o.out, name)); err != nil {
			return err
		}
		defer files[i].Close()
	}
	engine := guard.New(model)
	past, err := share.Recent(filepath.Join(o.out, "input/events.jsonl"))
	if err != nil {
		return err
	}
	engine.Restore(past)
	enforcer := guard.NewEnforcer(engine)
	events := bufio.NewWriter(files[0])
	recorder := &capture.Recorder{Pseudonyms: pseudonyms, Tokens: tokens, Partners: partners, Host: o.host, Out: events, Vocabulary: known, Words: files[1], Rewrites: rewrites}
	calls := bufio.NewWriter(files[3])
	outside := &capture.Recorder{Pseudonyms: pseudonyms, Out: calls, Vocabulary: known, Outbound: true}
	outbound := envoy.NewLog(o.queue, outside, files[4], calls.Flush)
	decisions := envoy.NewLog(o.queue, recorder, files[2], events.Flush)

	link := &share.Link{Engine: engine, Enforcer: enforcer, File: o.control, Models: o.models, KillFile: o.kill, Name: o.name,
		Counts: func() (int64, int64) {
			return decisions.Written.Load() + outbound.Written.Load(), decisions.Lost.Load() + outbound.Lost.Load()
		}}
	if o.redis != "" {
		secret, err := os.ReadFile(o.secret)
		if err != nil {
			return err
		}
		link.Redis = redis.NewClient(&redis.Options{Addr: o.redis, Password: strings.TrimSpace(string(secret)), DialTimeout: 500 * time.Millisecond, MaxRetries: -1})
		defer link.Redis.Close()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	link.Start(ctx)

	listener, err := net.Listen("tcp", o.listen)
	if err != nil {
		return err
	}
	server := grpc.NewServer()
	proc.RegisterExternalProcessorServer(server, &envoy.Server{In: envoy.Lane{Recorder: recorder, Log: decisions}, Out: envoy.Lane{Recorder: outside, Log: outbound},
		Engine: engine, Enforce: enforcer, LabTime: o.labTime, Hops: o.hops})
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		server.GracefulStop()
	}()
	log.Printf("guard: ready on %s with model %s, remembered %d requests", o.listen, engine.Version(), len(past))
	err = server.Serve(listener)
	decisions.Close()
	outbound.Close()
	log.Printf("guard: wrote %d decisions, lost %d", decisions.Written.Load()+outbound.Written.Load(), decisions.Lost.Load()+outbound.Lost.Load())
	return err
}
