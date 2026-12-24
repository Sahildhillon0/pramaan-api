package main

import (
	"encoding/json"
	"flag"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"

	"pramaan/guard"
	"pramaan/identity"
	"pramaan/lab/capture"
	"pramaan/privacy"
)

func main() {
	log.SetFlags(0)
	listen := flag.String("listen", "127.0.0.1:8901", "loopback address to listen on")
	target := flag.String("target", "http://127.0.0.1:8900", "local gateway to record")
	host := flag.String("host", "crapi.local", "host name written to events")
	out := flag.String("out", "runs/crapi/input", "output folder")
	private := flag.String("private", ".lab", "folder for the key, never committed")
	vocab := flag.String("vocab", "", "JSON list of path words known from code and specs")
	har := flag.String("har", "", "read this recorded traffic file instead of listening")
	claims := flag.Bool("claims", false, "read users from tokens without a key; only for recorded traffic the app already checked")
	model := flag.String("model", "", "with -har: judge each request with this model and write decisions")
	flag.Parse()
	if *har != "" {
		if err := read(*har, *host, *out, *private, *vocab, *model, *claims); err != nil {
			log.Fatal("capture: ", err)
		}
		return
	}
	if err := run(*listen, *target, *host, *out, *private, *vocab); err != nil {
		log.Fatal("capture: ", err)
	}
}

func run(listen, target, host, out, private, vocab string) error {
	to, err := url.Parse(target)
	if err != nil {
		return err
	}
	address, _, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	for _, h := range []string{address, to.Hostname()} {
		if ip := net.ParseIP(h); ip == nil || !ip.IsLoopback() {
			log.Fatalf("capture: %q is not a loopback address", h)
		}
	}
	key, err := privacy.LoadOrCreateKey(filepath.Join(private, "hmac.key"))
	if err != nil {
		return err
	}
	pseudonyms, err := privacy.New("k1", key)
	if err != nil {
		return err
	}
	known, err := capture.LoadVocabulary(vocab)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	events, err := os.Create(filepath.Join(out, "events.jsonl"))
	if err != nil {
		return err
	}
	defer events.Close()
	words, err := os.Create(filepath.Join(out, "words.jsonl"))
	if err != nil {
		return err
	}
	defer words.Close()
	recorder := &capture.Recorder{Pseudonyms: pseudonyms, Host: host, Out: events, Words: words, Vocabulary: known}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(to) }}
	return http.ListenAndServe(listen, recorder.Wrap(proxy))
}

func read(har, host, out, private, vocab, model string, claims bool) error {
	key, err := privacy.LoadOrCreateKey(filepath.Join(private, "hmac.key"))
	if err != nil {
		return err
	}
	pseudonyms, err := privacy.New("k1", key)
	if err != nil {
		return err
	}
	known, err := capture.LoadVocabulary(vocab)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	file, err := os.Open(har)
	if err != nil {
		return err
	}
	defer file.Close()
	events, err := os.Create(filepath.Join(out, "events.jsonl"))
	if err != nil {
		return err
	}
	defer events.Close()
	words, err := os.Create(filepath.Join(out, "words.jsonl"))
	if err != nil {
		return err
	}
	defer words.Close()
	recorder := &capture.Recorder{Pseudonyms: pseudonyms, Host: host, Out: events, Words: words, Vocabulary: known}
	if claims {
		recorder.Tokens = identity.Recorded{}
		recorder.AnyKey = true
	}
	if model != "" {
		m, err := guard.LoadModel(model)
		if err != nil {
			return err
		}
		folder := filepath.Join(filepath.Dir(filepath.Clean(out)), "output")
		if err := os.MkdirAll(folder, 0o755); err != nil {
			return err
		}
		decisions, err := os.Create(filepath.Join(folder, "decisions.jsonl"))
		if err != nil {
			return err
		}
		defer decisions.Close()
		engine, encoder := guard.New(m), json.NewEncoder(decisions)
		recorder.Judge = func(e *capture.Event) (*capture.Refusal, func()) {
			d := engine.Decide(e)
			return nil, func() { _ = encoder.Encode(engine.Finish(e, d)) }
		}
	}
	n, err := recorder.HAR(file)
	log.Printf("capture: %d requests read from %s", n, har)
	if recorder.NoSource > 0 {
		log.Printf("capture: %d requests have no client address, so checks that count by address see them as one address", recorder.NoSource)
	}
	return err
}
