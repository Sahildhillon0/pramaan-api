package main

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"pramaan/lab/capture"
	"pramaan/lab/paisabank"
	"pramaan/lab/traffic"
	"pramaan/privacy"
)

func main() {
	log.SetFlags(0)
	set := flag.String("set", "dev", "traffic set: dev or reserved")
	out := flag.String("out", "runs/dev", "output folder")
	private := flag.String("private", ".lab", "folder for the key and planted values, never committed")
	leak := flag.Bool("break-privacy", false, "write raw paths on purpose, to check that the leak test fails")
	vocab := flag.String("vocab", "", "JSON list of path words known from code and specs")
	flag.Parse()
	if err := run(*set, *out, *private, *vocab, *leak); err != nil {
		log.Fatal("lab: ", err)
	}
}

func run(set, out, private, vocab string, leak bool) error {
	seed := uint64(1)
	if set == "reserved" {
		seed = 2
	}
	users := paisabank.Seed(traffic.UserCount, seed)
	scripts, err := traffic.Scripts(set, users)
	if err != nil {
		return err
	}
	key, err := privacy.LoadOrCreateKey(filepath.Join(private, "hmac.key"))
	if err != nil {
		return err
	}
	pseudonyms, err := privacy.New("k1", key)
	if err != nil {
		return err
	}
	if err := writePlanted(filepath.Join(private, "planted-"+set+".json"), users); err != nil {
		return err
	}
	for _, dir := range []string{"input", "labels"} {
		if err := os.MkdirAll(filepath.Join(out, dir), 0o755); err != nil {
			return err
		}
	}
	file, err := os.Create(filepath.Join(out, "input", "events.jsonl"))
	if err != nil {
		return err
	}
	defer file.Close()
	buffer := bufio.NewWriter(file)
	words, err := os.Create(filepath.Join(out, "input", "words.jsonl"))
	if err != nil {
		return err
	}
	defer words.Close()
	known, err := capture.LoadVocabulary(vocab)
	if err != nil {
		return err
	}

	signing := make([]byte, 32)
	if _, err := rand.Read(signing); err != nil {
		return err
	}
	app := httptest.NewServer(paisabank.New(users, signing).Mux)
	defer app.Close()
	target, err := url.Parse(app.URL)
	if err != nil {
		return err
	}
	recorder := &capture.Recorder{Pseudonyms: pseudonyms, TokenSecret: signing, Host: "api.paisabank.local",
		Partners: map[string]string{paisabank.PartnerKey: "settlement-partner"}, Out: buffer, Vocabulary: known, Words: words, LeakForTest: leak}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(target) }}
	gateway := httptest.NewServer(recorder.Wrap(proxy))
	defer gateway.Close()

	began := time.Now()
	labels, err := traffic.Run(&http.Client{Timeout: 10 * time.Second}, gateway.URL,
		time.Date(2026, 1, 5, 3, 30, 0, 0, time.UTC), seed, scripts)
	if err != nil {
		return err
	}
	if err := recorder.Err(); err != nil {
		return err
	}
	if err := buffer.Flush(); err != nil {
		return err
	}
	if err := writeLabels(filepath.Join(out, "labels", "labels.jsonl"), labels); err != nil {
		return err
	}
	fmt.Printf("lab: replayed %d requests from %d actors (%s set) in %s\n",
		len(labels), len(scripts), set, time.Since(began).Round(time.Millisecond))
	return nil
}

func writeLabels(path string, labels []traffic.Label) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	for _, l := range labels {
		if err := encoder.Encode(l); err != nil {
			return err
		}
	}
	return nil
}

func writePlanted(path string, users []*paisabank.User) error {
	planted := map[string][]string{"partner_key": {paisabank.PartnerKey}}
	for _, u := range users {
		for kind, values := range map[string][]string{
			"user_id": {u.ID}, "username": {u.Username}, "password": {u.Password}, "name": {u.Name}, "nickname": {u.Nick},
			"phone": {u.Phone}, "pan": {u.PAN}, "aadhaar": {u.Aadhaar}, "card": {u.Card}, "otp": {u.OTP},
			"profile_id": {u.ProfileID}, "customer_id": {u.CustomerID}, "account": u.Accounts, "statement": u.Statements,
		} {
			planted[kind] = append(planted[kind], values...)
		}
	}
	data, err := json.MarshalIndent(planted, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
