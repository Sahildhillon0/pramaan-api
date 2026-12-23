package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"pramaan/guard"
	"pramaan/guard/envoy"
	"pramaan/identity"
	"pramaan/lab/capture"
	"pramaan/privacy"

	proc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
)

type options struct {
	listen, model, vocab, key, jwks, shared, partners, out, host string
	labTime                                                      bool
	hops, queue                                                  int
}

func main() {
	log.SetFlags(0)
	var o options
	flag.StringVar(&o.listen, "listen", "127.0.0.1:9002", "address Envoy connects to")
	flag.StringVar(&o.model, "model", "", "ownership model")
	flag.StringVar(&o.vocab, "vocab", "", "JSON list of path words known from code and specs")
	flag.StringVar(&o.key, "key", ".lab/hmac.key", "pseudonym key file")
	flag.StringVar(&o.jwks, "jwks", "", "public keys for RS256 tokens")
	flag.StringVar(&o.shared, "shared-key", "", "key file for HS256 tokens")
	flag.StringVar(&o.partners, "partners", "", "JSON file of partner API keys and names")
	flag.StringVar(&o.out, "out", "runs/live", "output folder")
	flag.StringVar(&o.host, "host", "", "host name written to events, default is the request's")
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
	known, err := capture.LoadVocabulary(o.vocab)
	if err != nil {
		return err
	}
	var files [5]*os.File
	for i, name := range []string{"input/events.jsonl", "input/words.jsonl", "output/decisions.jsonl", "input/outbound.jsonl", "output/outbound.jsonl"} {
		path := filepath.Join(o.out, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if files[i], err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err != nil {
			return err
		}
		defer files[i].Close()
	}
	events := bufio.NewWriter(files[0])
	recorder := &capture.Recorder{Pseudonyms: pseudonyms, Tokens: tokens, Partners: partners, Host: o.host, Out: events, Vocabulary: known, Words: files[1]}
	calls := bufio.NewWriter(files[3])
	outside := &capture.Recorder{Pseudonyms: pseudonyms, Out: calls, Vocabulary: known, Outbound: true}
	outbound := envoy.NewLog(o.queue, outside, files[4], calls.Flush)
	decisions := envoy.NewLog(o.queue, recorder, files[2], events.Flush)

	listener, err := net.Listen("tcp", o.listen)
	if err != nil {
		return err
	}
	server := grpc.NewServer()
	proc.RegisterExternalProcessorServer(server, &envoy.Server{In: envoy.Lane{Recorder: recorder, Log: decisions}, Out: envoy.Lane{Recorder: outside, Log: outbound},
		Engine: guard.New(model), LabTime: o.labTime, Hops: o.hops})
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		server.GracefulStop()
	}()
	log.Printf("guard: observing on %s with model %s", o.listen, model.Version)
	err = server.Serve(listener)
	decisions.Close()
	outbound.Close()
	log.Printf("guard: wrote %d decisions, lost %d", decisions.Written.Load()+outbound.Written.Load(), decisions.Lost.Load()+outbound.Lost.Load())
	return err
}
