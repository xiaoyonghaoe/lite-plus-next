package config

import (
	"slices"
	"testing"
)

func TestApplyTLSDefaultsAppendsRandomPortLocalhostOrigins(t *testing.T) {
	cfg := Config{
		ListenAddr: ":43210",
		TLSEnabled: true,
		RPID:       "localhost",
		RPOrigins:  []string{"http://localhost:5173"},
	}
	cfg.ApplyTLSDefaults(false)

	for _, want := range []string{"https://localhost:43210", "https://127.0.0.1:43210"} {
		if !slices.Contains(cfg.RPOrigins, want) {
			t.Fatalf("expected RPOrigins to contain %s, got %v", want, cfg.RPOrigins)
		}
	}
	if !cfg.CookieSecure {
		t.Fatalf("expected CookieSecure=true when TLSEnabled=true")
	}

	cfgDom := Config{
		ListenAddr:  "127.0.0.1:29777",
		TLSEnabled:  true,
		TLSDomain:   "node1.example.com",
		TLSPublicIP: "203.0.113.5",
		RPID:        "localhost",
	}
	cfgDom.ApplyTLSDefaults(false)
	if cfgDom.RPID != "node1.example.com" {
		t.Fatalf("expected RPID derived from TLSDomain, got %s", cfgDom.RPID)
	}
	for _, want := range []string{
		"https://localhost:29777",
		"https://127.0.0.1:29777",
		"https://node1.example.com:29777",
		"https://node1.example.com",
		"https://203.0.113.5:29777",
	} {
		if !slices.Contains(cfgDom.RPOrigins, want) {
			t.Fatalf("expected RPOrigins to contain %s, got %v", want, cfgDom.RPOrigins)
		}
	}
}
