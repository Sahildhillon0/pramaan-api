package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"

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
	flag.Parse()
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
