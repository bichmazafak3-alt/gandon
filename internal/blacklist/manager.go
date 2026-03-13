package blacklist

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var domainPattern = regexp.MustCompile(`([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}`)

type sourceType string

const (
	sourceAuto sourceType = "auto"
	sourcePAC  sourceType = "pac"
	sourceTXT  sourceType = "txt"
	sourceCSV  sourceType = "csv"
	sourceJSON sourceType = "json"
)

type Source struct {
	URL  string
	Type sourceType
}

type Manager struct {
	mu      sync.RWMutex
	domains map[string]struct{}
	sources []Source
	client  *http.Client
}

func New(seed []string) *Manager {
	m := &Manager{
		domains: make(map[string]struct{}),
		sources: []Source{
			{URL: "https://antizapret.prostovpn.org/proxy.pac", Type: sourcePAC},
			{URL: "https://raw.githubusercontent.com/ValdikSS/GoodbyeDPI/master/russia-blacklist.txt", Type: sourceTXT},
			{URL: "https://antifilter.download/list/domains.lst", Type: sourceTXT},
			{URL: "https://raw.githubusercontent.com/zapret-info/z-i/master/dump.csv", Type: sourceCSV},
			{URL: "https://reestr.rublacklist.net/api/v3/domains/", Type: sourceJSON},
		},
		client: &http.Client{Timeout: 20 * time.Second},
	}
	m.Add(seed...)
	return m
}

func (m *Manager) StartAutoRefresh(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		_ = m.Refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Manager) Refresh(ctx context.Context) error {
	var errs []error
	for _, src := range m.sources {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		resp, err := m.client.Do(req)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if resp.StatusCode >= 400 {
			errs = append(errs, errors.New(resp.Status))
			resp.Body.Close()
			continue
		}
		if err := m.parseSource(resp.Body, src.Type); err != nil {
			errs = append(errs, err)
		}
		resp.Body.Close()
	}
	return errors.Join(errs...)
}

func (m *Manager) parseSource(r io.Reader, typ sourceType) error {
	switch typ {
	case sourceCSV:
		return m.parseCSV(r)
	case sourceJSON:
		return m.parseJSON(r)
	case sourcePAC, sourceTXT, sourceAuto:
		fallthrough
	default:
		return m.parseText(r)
	}
}

func (m *Manager) parseText(r io.Reader) error {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		m.Add(extractDomains(scanner.Text())...)
	}
	return scanner.Err()
}

func (m *Manager) parseCSV(r io.Reader) error {
	reader := csv.NewReader(r)
	reader.FieldsPerRecord = -1
	for {
		record, err := reader.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		for _, field := range record {
			m.Add(extractDomains(field)...)
		}
	}
}

func (m *Manager) parseJSON(r io.Reader) error {
	var payload any
	if err := json.NewDecoder(r).Decode(&payload); err != nil {
		return err
	}
	walkAndCollect(payload, m)
	return nil
}

func walkAndCollect(v any, m *Manager) {
	switch vv := v.(type) {
	case map[string]any:
		for _, value := range vv {
			walkAndCollect(value, m)
		}
	case []any:
		for _, item := range vv {
			walkAndCollect(item, m)
		}
	case string:
		m.Add(extractDomains(vv)...)
	}
}

func (m *Manager) Add(hosts ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, h := range hosts {
		h = normalizeHost(h)
		if h == "" {
			continue
		}
		m.domains[h] = struct{}{}
	}
}

func (m *Manager) Contains(host string) bool {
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

func stripPort(hostport string) string {
	if i := strings.LastIndex(hostport, ":"); i > -1 && !strings.Contains(hostport[i+1:], "]") {
		return hostport[:i]
	}
	return hostport
}
