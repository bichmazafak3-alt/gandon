package blacklist

import (
	"strings"
	"testing"
)

func TestExtractDomains(t *testing.T) {
	got := extractDomains("||discord.com^ | | sub.github.com")
	if len(got) < 2 {
		t.Fatalf("expected >=2 domains, got %v", got)
	}
}

func TestContainsSubdomain(t *testing.T) {
	m := New(nil)
	m.Add("discord.com")
	if !m.Contains("cdn.discord.com:443") {
		t.Fatal("expected subdomain match")
	}
}

func TestParseJSON(t *testing.T) {
	m := New(nil)
	jsonPayload := `{"domains": ["example.com", "api.test.io"], "nested": {"host": "discord.gg"}}`
	if err := m.parseJSON(strings.NewReader(jsonPayload)); err != nil {
		t.Fatalf("parseJSON error: %v", err)
	}
	if !m.Contains("discord.gg") || !m.Contains("api.test.io") {
		t.Fatalf("missing parsed domains")
	}
}
