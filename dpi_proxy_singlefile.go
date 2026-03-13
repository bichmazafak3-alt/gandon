package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

var domainPattern = regexp.MustCompile(`([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}`)

var seedDomains = []string{
	"discord.com", "discordapp.com", "discord.gg",
	"youtube.com", "googlevideo.com", "ytimg.com",
	"instagram.com", "facebook.com", "fbcdn.net",
	"twitter.com", "x.com", "twimg.com",
	"github.com", "gist.github.com", "githubusercontent.com",
	"openai.com", "chatgpt.com", "oaistatic.com",
	"medium.com", "notion.so",
	"docker.com", "hub.docker.com", "docker.io",
	"steampowered.com", "steamcommunity.com", "steamstatic.com",
	"epicgames.com", "unrealengine.com", "cdn.epicgames.com",
	"riotgames.com", "leagueoflegends.com", "valorant.com",
	"battle.net", "blizzard.com", "ea.com", "origin.com",
	"ubisoft.com", "playstation.com", "xbox.com", "nintendo.com",
	"minecraft.net", "mojang.com", "roblox.com", "twitch.tv",
}

var blacklistSources = []string{
	"https://antizapret.prostovpn.org/proxy.pac",
	"https://raw.githubusercontent.com/ValdikSS/GoodbyeDPI/master/russia-blacklist.txt",
	"https://antifilter.download/list/domains.lst",
	"https://raw.githubusercontent.com/zapret-info/z-i/master/dump.csv",
	"https://reestr.rublacklist.net/api/v3/domains/",
}

type blacklistManager struct {
	mu      sync.RWMutex
	domains map[string]struct{}
	client  *http.Client
}

func newBlacklistManager() *blacklistManager {
	m := &blacklistManager{domains: map[string]struct{}{}, client: &http.Client{Timeout: 20 * time.Second}}
	m.add(seedDomains...)
	return m
}

func (m *blacklistManager) add(hosts ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, h := range hosts {
		h = normalizeHost(h)
		if h != "" {
			m.domains[h] = struct{}{}
		}
	}
}

func (m *blacklistManager) contains(host string) bool {
	host = normalizeHost(stripPort(host))
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.domains[host]; ok {
		return true
	}
	parts := strings.Split(host, ".")
	for i := 1; i < len(parts)-1; i++ {
		if _, ok := m.domains[strings.Join(parts[i:], ".")]; ok {
			return true
		}
	}
	return false
}

func (m *blacklistManager) refresh(ctx context.Context) error {
	var errs []error
	for _, src := range blacklistSources {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
		resp, err := m.client.Do(req)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if resp.StatusCode >= 400 {
			errs = append(errs, fmt.Errorf("%s: %s", src, resp.Status))
			resp.Body.Close()
			continue
		}
		_ = parseByType(resp.Body, src, m)
		resp.Body.Close()
	}
	return errors.Join(errs...)
}

func parseByType(r io.Reader, src string, m *blacklistManager) error {
	if strings.HasSuffix(src, ".csv") {
		reader := csv.NewReader(r)
		reader.FieldsPerRecord = -1
		for {
			rec, err := reader.Read()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			for _, f := range rec {
				m.add(extractDomains(f)...)
			}
		}
	}
	if strings.Contains(src, "/api/") {
		var payload any
		if err := json.NewDecoder(r).Decode(&payload); err != nil {
			return err
		}
		collectJSONDomains(payload, m)
		return nil
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		m.add(extractDomains(sc.Text())...)
	}
	return sc.Err()
}

func collectJSONDomains(v any, m *blacklistManager) {
	switch vv := v.(type) {
	case map[string]any:
		for _, v := range vv {
			collectJSONDomains(v, m)
		}
	case []any:
		for _, v := range vv {
			collectJSONDomains(v, m)
		}
	case string:
		m.add(extractDomains(vv)...)
	}
}

type dpiHandler struct{}

func (h dpiHandler) mutateAndChunk(raw []byte) [][]byte {
	payload := mutateHostCase(raw)
	split := []int{2, 5, 9}
	if len(payload) < 10 {
		return [][]byte{payload}
	}
	out := make([][]byte, 0, len(split)+1)
	start := 0
	for _, p := range split {
		if p <= start || p >= len(payload) {
			continue
		}
		out = append(out, append([]byte(nil), payload[start:p]...))
		start = p
	}
	out = append(out, append([]byte(nil), payload[start:]...))
	return out
}

func mutateHostCase(payload []byte) []byte {
	lines := strings.Split(string(payload), "\r\n")
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	for i, ln := range lines {
		if strings.HasPrefix(strings.ToLower(ln), "host:") {
			h := []byte("Host")
			for j := range h {
				if r.Intn(2) == 0 {
					h[j] = byte(strings.ToLower(string(h[j]))[0])
				}
			}
			parts := strings.SplitN(ln, ":", 2)
			if len(parts) == 2 {
				lines[i] = string(h) + ":" + parts[1]
			}
			break
		}
	}
	return []byte(strings.Join(lines, "\r\n"))
}

func resolveDoH(ctx context.Context, provider, host string) (string, error) {
	q := url.QueryEscape(host)
	u := "https://cloudflare-dns.com/dns-query?name=" + q + "&type=A"
	if provider == "google" {
		u = "https://dns.google/resolve?name=" + q + "&type=A"
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("accept", "application/dns-json")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var d struct {
		Answer []struct {
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return "", err
	}
	for _, a := range d.Answer {
		if net.ParseIP(a.Data) != nil {
			return a.Data, nil
		}
	}
	return "", errors.New("no A records")
}

type candidate struct {
	Addr    string
	Alive   bool
	Latency time.Duration
	Err     string
}

func scanCandidates(ctx context.Context, addresses []string, timeout time.Duration) []candidate {
	res := make([]candidate, 0, len(addresses))
	ch := make(chan candidate, len(addresses))
	var wg sync.WaitGroup
	for _, a := range addresses {
		if strings.TrimSpace(a) == "" {
			continue
		}
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			start := time.Now()
			c, err := net.DialTimeout("tcp", addr, timeout)
			if err != nil {
				ch <- candidate{Addr: addr, Err: err.Error()}
				return
			}
			_ = c.Close()
			client := &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
			req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+addr, nil)
			_, err = client.Do(req)
			if err != nil {
				ch <- candidate{Addr: addr, Alive: true, Latency: time.Since(start), Err: err.Error()}
				return
			}
			ch <- candidate{Addr: addr, Alive: true, Latency: time.Since(start)}
		}(a)
	}
	wg.Wait()
	close(ch)
	for x := range ch {
		res = append(res, x)
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Alive != res[j].Alive {
			return res[i].Alive
		}
		return res[i].Latency < res[j].Latency
	})
	return res
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "proxy listen address")
	dohProvider := flag.String("doh", "cloudflare", "doh provider: cloudflare|google")
	refresh := flag.Duration("refresh", 30*time.Minute, "blacklist refresh interval")
	voice := flag.String("voice", "162.159.128.233:443", "discord voice udp endpoint for keepalive")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	bl := newBlacklistManager()
	if err := bl.refresh(ctx); err != nil {
		log.Printf("initial blacklist refresh warning: %v", err)
	}
	go func() {
		t := time.NewTicker(*refresh)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := bl.refresh(ctx); err != nil {
					log.Printf("blacklist refresh warning: %v", err)
				}
			}
		}
	}()

	stopVoice := make(chan struct{})
	go keepDiscordVoiceAlive(*voice, stopVoice)
	go func() { <-ctx.Done(); close(stopVoice) }()

	dpi := dpiHandler{}
	mux := http.NewServeMux()
	mux.HandleFunc("/alts", func(w http.ResponseWriter, r *http.Request) {
		cand := strings.Split(r.URL.Query().Get("candidates"), ",")
		if len(cand) == 0 || cand[0] == "" {
			http.Error(w, "usage: /alts?candidates=host:port,host:port", http.StatusBadRequest)
			return
		}
		for _, c := range scanCandidates(r.Context(), cand, 1500*time.Millisecond) {
			fmt.Fprintf(w, "%s alive=%t latency=%s err=%s\n", c.Addr, c.Alive, c.Latency, c.Err)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			handleConnect(w, r, bl, *dohProvider)
			return
		}
		if bl.contains(r.Host) {
			handleHTTPByChunks(w, r, dpi)
			return
		}
		simpleForward(w, r)
	})

	srv := &http.Server{Addr: *listen, Handler: mux}
	go func() {
		<-ctx.Done()
		_ = srv.Shutdown(context.Background())
	}()
	log.Printf("single-file dpi proxy started on %s", *listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func handleConnect(w http.ResponseWriter, r *http.Request, bl *blacklistManager, dohProvider string) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	target := r.Host
	if bl.contains(target) {
		host := stripPort(target)
		if ip, err := resolveDoH(r.Context(), dohProvider, host); err == nil {
			target = net.JoinHostPort(ip, portPart(r.Host))
		}
	}

	serverConn, err := net.DialTimeout("tcp", target, 6*time.Second)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer serverConn.Close()
	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go io.Copy(serverConn, clientConn)
	_, _ = io.Copy(clientConn, serverConn)
}

func handleHTTPByChunks(w http.ResponseWriter, r *http.Request, dpi dpiHandler) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = r.Host
	}
	conn, err := net.DialTimeout("tcp", outReq.URL.Host, 5*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer conn.Close()

	var b strings.Builder
	_ = outReq.Write(&b)
	for _, c := range dpi.mutateAndChunk([]byte(b.String())) {
		if _, err := conn.Write(c); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		time.Sleep(8 * time.Millisecond)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func simpleForward(w http.ResponseWriter, r *http.Request) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = r.Host
	}
	resp, err := http.DefaultTransport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func keepDiscordVoiceAlive(remote string, stop <-chan struct{}) {
	raddr, err := net.ResolveUDPAddr("udp", remote)
	if err != nil {
		log.Printf("voice resolve warning: %v", err)
		return
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		log.Printf("voice dial warning: %v", err)
		return
	}
	defer conn.Close()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	probe := []byte{0x80, 0xC8, 0x00, 0x06}
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			_, _ = conn.Write(probe)
		}
	}
}

func extractDomains(line string) []string {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
		return nil
	}
	matches := domainPattern.FindAllString(trimmed, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		u, err := url.Parse("http://" + m)
		if err == nil && u.Hostname() != "" {
			out = append(out, normalizeHost(u.Hostname()))
		}
	}
	return out
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	host = strings.TrimPrefix(host, "*.")
	host = strings.TrimPrefix(host, ".")
	return host
}

func stripPort(h string) string {
	if i := strings.LastIndex(h, ":"); i > 0 {
		return h[:i]
	}
	return h
}

func portPart(h string) string {
	if i := strings.LastIndex(h, ":"); i > 0 {
		return h[i+1:]
	}
	return "443"
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func init() {
	log.SetOutput(os.Stdout)
}
