package doh

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	httpClient *http.Client
	provider   string
}

type response struct {
	Answer []struct {
		Data string `json:"data"`
	} `json:"Answer"`
}

func New(provider string, timeout time.Duration) *Client {
	return &Client{
		httpClient: &http.Client{Timeout: timeout},
		provider:   strings.ToLower(provider),
	}
}

func (c *Client) ResolveA(ctx context.Context, host string) ([]net.IP, error) {
	u := c.endpoint(host)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("accept", "application/dns-json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("doh query failed with status %s", resp.Status)
	}

	var decoded response
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		return nil, err
	}

	ips := make([]net.IP, 0, len(decoded.Answer))
	for _, a := range decoded.Answer {
		if ip := net.ParseIP(a.Data); ip != nil {
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no A records for %s", host)
	}
	return ips, nil
}

func (c *Client) endpoint(host string) string {
	q := url.QueryEscape(host)
	if c.provider == "google" {
		return "https://dns.google/resolve?name=" + q + "&type=A"
	}
	return "https://cloudflare-dns.com/dns-query?name=" + q + "&type=A"
}
