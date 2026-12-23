package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"pramaan/lab/paisabank"
	"pramaan/lab/traffic"
)

type result struct {
	Requests int     `json:"requests"`
	Failed   int     `json:"failed"`
	P50      float64 `json:"p50_ms"`
	P95      float64 `json:"p95_ms"`
	P99      float64 `json:"p99_ms"`
}

type sample struct {
	took time.Duration
	ok   bool
	at   time.Time
}

func main() {
	log.SetFlags(0)
	plain := flag.String("plain", "http://envoy:10001", "Envoy alone")
	guarded := flag.String("guarded", "http://envoy:10000", "Envoy with the guard")
	rate := flag.Int("rate", 300, "requests a second")
	seconds := flag.Int("seconds", 3, "seconds per round")
	rounds := flag.Int("rounds", 5, "rounds for each path, taken in turns")
	answered := flag.Bool("answered", false, "send one round through the guard only and print when each answer arrived")
	flag.Parse()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 64}}
	users := paisabank.Seed(traffic.UserCount, 1)[10:40]
	tokens := make([]string, len(users))
	for i, u := range users {
		body := fmt.Sprintf(`{"username":%q,"password":%q}`, u.Username, u.Password)
		resp, err := client.Post(*plain+"/v2/auth/login", "application/json", strings.NewReader(body))
		if err != nil {
			log.Fatal("load: ", err)
		}
		var out struct{ Token string }
		err = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if err != nil || out.Token == "" {
			log.Fatal("load: login failed with status ", resp.StatusCode)
		}
		tokens[i] = out.Token
	}
	send := func(base string, i int) sample {
		u := users[i%len(users)]
		path := []string{"/v2/me/accounts", "/v2/accounts/" + u.Accounts[0], "/v2/accounts/" + u.Accounts[0] + "/transactions"}[i/len(users)%3]
		req, _ := http.NewRequest("GET", base+path, nil)
		req.Header.Set("Authorization", "Bearer "+tokens[i%len(users)])
		began := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return sample{time.Since(began), false, time.Now()}
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return sample{time.Since(began), err == nil && resp.StatusCode == 200, time.Now()}
	}
	round := func(base string, n int) []sample {
		out := make([]sample, n)
		var wg sync.WaitGroup
		tick := time.NewTicker(time.Second / time.Duration(*rate))
		defer tick.Stop()
		for i := range n {
			<-tick.C
			wg.Go(func() { out[i] = send(base, i) })
		}
		wg.Wait()
		return out
	}
	if *answered {
		var at []int64
		for _, s := range round(*guarded, *rate**seconds) {
			if s.ok {
				at = append(at, s.at.UnixMicro())
			}
		}
		_ = json.NewEncoder(os.Stdout).Encode(at)
		return
	}
	total := map[string][]sample{}
	paths := []string{*plain, *guarded}
	for _, base := range paths {
		round(base, *rate)
	}
	for n := range *rounds {
		for i := range paths {
			base := paths[(i+n)%2]
			total[base] = append(total[base], round(base, *rate**seconds)...)
		}
	}
	summary := func(all []sample) result {
		r := result{Requests: len(all)}
		var times []time.Duration
		for _, s := range all {
			if !s.ok {
				r.Failed++
				continue
			}
			times = append(times, s.took)
		}
		if len(times) == 0 {
			return r
		}
		slices.Sort(times)
		at := func(p float64) float64 { return float64(times[int(p*float64(len(times)-1))].Microseconds()) / 1000 }
		r.P50, r.P95, r.P99 = at(0.50), at(0.95), at(0.99)
		return r
	}
	encoder := json.NewEncoder(os.Stdout)
	_ = encoder.Encode(map[string]any{"rate": *rate, "cpus": runtime.NumCPU(), "warmup_each": *rate, "envoy_alone": summary(total[*plain]), "with_guard": summary(total[*guarded])})
}
