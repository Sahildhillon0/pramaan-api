package main

import (
	"bufio"
	"cmp"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"pramaan/guard"
	"pramaan/identity"
	"pramaan/lab/capture"
	"pramaan/lab/estate"
	"pramaan/lab/paisabank"
	"pramaan/lab/traffic"
	"pramaan/privacy"
)

var start = time.Date(2026, 1, 5, 3, 30, 0, 0, time.UTC)

func main() {
	log.SetFlags(0)
	set := flag.String("set", "dev", "traffic set: train, dev, estate or reserved")
	out := flag.String("out", "runs/dev", "output folder")
	private := flag.String("private", ".lab", "folder for the key and planted values, never committed")
	leak := flag.Bool("break-privacy", false, "write raw paths on purpose, to check that the leak test fails")
	vocab := flag.String("vocab", "", "JSON list of path words known from code and specs")
	model := flag.String("model", "", "ownership model; when set, decisions are written too")
	control := flag.String("control", "", "policy file; when set, decisions are enforced")
	choices := flag.Uint64("choices", 0, "another random seed for what people do, same people and records")
	guards := flag.Int("guards", 1, "how many guards share the traffic")
	sticky := flag.Bool("sticky", true, "with several guards, one user always reaches the same guard")
	raw := flag.Bool("har", false, "also save the raw synthetic traffic as traffic.har in the private folder")
	people := flag.Uint64("people", 0, "which synthetic people to use, 0 means the usual ones for this set")
	rewrites := flag.String("rewrites", "", "JSON list of public paths that the gateway renames")
	serve := flag.String("serve", "", "only run PaisaBank on this address, inside the lab network")
	through := flag.String("through", "", "send the traffic to this gateway instead of the built-in one")
	egress := flag.String("egress", "", "gateway for calls to the KYC provider, used with -serve")
	supply := flag.String("provider", "", "only run the mock KYC provider on this address")
	shared := flag.String("shared-key", "", "token key file, needed with -serve")
	flag.Parse()
	if *serve != "" {
		log.Fatal("lab: ", serveApp(*serve, *shared, *egress))
	}
	if *supply != "" {
		log.Fatal("lab: ", http.ListenAndServe(*supply, provider(paisabank.Seed(traffic.UserCount, 1), "dev")))
	}
	if *through != "" {
		if err := replay(*set, *out, *through); err != nil {
			log.Fatal("lab: ", err)
		}
		return
	}
	if err := run(*set, *out, *private, *vocab, *rewrites, *model, *control, *people, *choices, *leak, *raw, *guards, *sticky); err != nil {
		log.Fatal("lab: ", err)
	}
}

func run(set, out, private, vocab, rewrites, model, control string, seed, choices uint64, leak, raw bool, guards int, sticky bool) error {
	if seed == 0 {
		seed = map[string]uint64{"reserved": 2, "blind": 3}[set]
	}
	seed = max(seed, 1)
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
	renamed, err := capture.LoadRewrites(rewrites)
	if err != nil {
		return err
	}
	known, err := capture.LoadVocabulary(vocab)
	if err != nil {
		return err
	}

	signing := make([]byte, 32)
	if _, err := rand.Read(signing); err != nil {
		return err
	}
	bank := paisabank.New(users, signing)
	var pages http.Handler = bank.Mux
	if set == "estate" {
		pages = estate.Handler(bank.Mux)
	}
	var saved har
	if raw {
		pages = saved.wrap(pages)
	}
	app := httptest.NewServer(pages)
	defer app.Close()
	target, err := url.Parse(app.URL)
	if err != nil {
		return err
	}
	recorder := &capture.Recorder{Pseudonyms: pseudonyms, Tokens: identity.Shared(signing), Host: "api.paisabank.local",
		Partners: map[string]string{paisabank.PartnerKey: "settlement-partner"}, Out: buffer, Vocabulary: known, Words: words, Rewrites: renamed, LeakForTest: leak}
	outFile, err := os.Create(filepath.Join(out, "input", "outbound.jsonl"))
	if err != nil {
		return err
	}
	defer outFile.Close()
	outside := &capture.Recorder{Pseudonyms: pseudonyms, Host: "kyc.provider.lab", Out: outFile, Vocabulary: known, Outbound: true}
	if model != "" {
		m, err := guard.LoadModel(model)
		if err != nil {
			return err
		}
		var engines []*guard.Engine
		var enforcers []*guard.Enforcer
		for range max(1, guards) {
			engines = append(engines, guard.New(m))
			enforcers = append(enforcers, guard.NewEnforcer(engines[len(engines)-1]))
		}
		if control != "" {
			var c guard.Control
			data, err := os.ReadFile(control)
			if err == nil {
				err = json.Unmarshal(data, &c)
			}
			for _, f := range enforcers {
				if err == nil {
					err = f.Set(c)
				}
			}
			if err != nil {
				return err
			}
		}
		for r, name := range map[*capture.Recorder]string{recorder: "decisions.jsonl", outside: "outbound.jsonl"} {
			done, err := attach(engines, enforcers, sticky, r, filepath.Join(out, "output", name))
			if err != nil {
				return err
			}
			defer done()
		}
	}
	egress := httptest.NewServer(outside.Wrap(provider(users, set)))
	defer egress.Close()
	bank.Egress = egress.URL
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target)
		r.Out.Header["X-Forwarded-For"] = r.In.Header["X-Forwarded-For"]
	}}
	gateway := httptest.NewServer(recorder.Wrap(proxy))
	defer gateway.Close()

	began := time.Now()
	labels, err := traffic.Run(&http.Client{Timeout: 10 * time.Second}, gateway.URL,
		start, cmp.Or(choices, seed), scripts)
	if err != nil {
		return err
	}
	if err := errors.Join(recorder.Err(), outside.Err()); err != nil {
		return err
	}
	if raw {
		if err := saved.save(filepath.Join(private, "traffic.har")); err != nil {
			return err
		}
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

func serveApp(address, shared, egress string) error {
	key, err := os.ReadFile(shared)
	if err != nil {
		return err
	}
	bank := paisabank.New(paisabank.Seed(traffic.UserCount, 1), key)
	bank.Egress = egress
	return http.ListenAndServe(address, bank.Mux)
}

func replay(set, out, gateway string) error {
	scripts, err := traffic.Scripts(set, paisabank.Seed(traffic.UserCount, 1))
	if err != nil {
		return err
	}
	labels, err := traffic.Run(&http.Client{Timeout: 10 * time.Second}, gateway, start, 1, scripts)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(out, "labels"), 0o755); err != nil {
		return err
	}
	fmt.Printf("lab: replayed %d requests through %s\n", len(labels), gateway)
	return writeLabels(filepath.Join(out, "labels", "labels.jsonl"), labels)
}

func attach(engines []*guard.Engine, enforcers []*guard.Enforcer, sticky bool, recorder *capture.Recorder, path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	file, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	encoder := json.NewEncoder(file)
	turn := 0
	recorder.Judge = func(e *capture.Event) (*capture.Refusal, func()) {
		n := turn % len(engines)
		if turn++; sticky {
			h := fnv.New32a()
			_, _ = h.Write([]byte(cmp.Or(e.Identity.ID, e.Source)))
			n = int(h.Sum32() % uint32(len(engines)))
		}
		engine, enforcer := engines[n], enforcers[n]
		d, refusal := enforcer.Apply(e, engine.Decide(e))
		return refusal, func() {
			if err := encoder.Encode(engine.Finish(e, d)); err != nil {
				log.Fatal("lab: ", err)
			}
		}
	}
	return func() { _ = file.Close() }, nil
}

func provider(users []*paisabank.User, set string) http.Handler {
	if set != "dev" && set != "estate" {
		return paisabank.Provider("", "")
	}
	return paisabank.Provider(users[traffic.Poisoned].CustomerID, users[traffic.Extended].CustomerID)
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
