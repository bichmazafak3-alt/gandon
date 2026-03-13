package altscanner

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"
)

type Candidate struct {
	Address string
	Latency time.Duration
	Alive   bool
	Err     string
}

type Scanner struct {
	timeout time.Duration
}

func New(timeout time.Duration) *Scanner {
	return &Scanner{timeout: timeout}
}

func (s *Scanner) Scan(ctx context.Context, addresses []string) []Candidate {
	results := make([]Candidate, 0, len(addresses))
	ch := make(chan Candidate, len(addresses))
	var wg sync.WaitGroup

	for _, addr := range addresses {
		addr := addr
		wg.Add(1)
		go func() {
			defer wg.Done()
			ch <- s.probe(ctx, addr)
		}()
	}

	wg.Wait()
	close(ch)
	for r := range ch {
		results = append(results, r)
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].Alive != results[j].Alive {
			return results[i].Alive
		}
		return results[i].Latency < results[j].Latency
	})
	return results
}

func (s *Scanner) probe(ctx context.Context, address string) Candidate {
	start := time.Now()
	dialer := &net.Dialer{Timeout: s.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return Candidate{Address: address, Alive: false, Err: err.Error()}
	}
	_ = conn.Close()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: s.timeout,
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+address, nil)
	resp, err := client.Do(req)
	if err != nil {
		return Candidate{Address: address, Alive: true, Latency: time.Since(start), Err: err.Error()}
	}
	resp.Body.Close()
	return Candidate{Address: address, Alive: true, Latency: time.Since(start)}
}
