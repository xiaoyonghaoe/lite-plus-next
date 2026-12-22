package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLiteCtl_SelfSignedTLS_CACertAndInsecure(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"tls":"self-signed"}`))
	}))
	defer ts.Close()

	// Write the test server's self-signed cert to a PEM file.
	certPath := filepath.Join(t.TempDir(), "panel-tls.crt")
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: ts.Certificate().Raw,
	})
	if err := os.WriteFile(certPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	// 1. Default TLS client MUST fail against untrusted self-signed cert.
	var out1, err1 bytes.Buffer
	code := run([]string{"--server", ts.URL, "--json", "health"}, strings.NewReader(""), &out1, &err1)
	if code == 0 {
		t.Fatalf("expected untrusted self-signed cert to fail without --ca-cert/--insecure-tls")
	}

	// 2. --ca-cert succeeds and returns valid JSON.
	var out2, err2 bytes.Buffer
	code = run([]string{"--panel", ts.URL, "--ca-cert", certPath, "--json", "health"}, strings.NewReader(""), &out2, &err2)
	if code != 0 {
		t.Fatalf("expected --ca-cert to succeed, got code=%d stderr=%s", code, err2.String())
	}
	var res map[string]any
	if err := json.Unmarshal(out2.Bytes(), &res); err != nil || res["ok"] != true {
		t.Fatalf("unexpected --ca-cert response: %q (%v)", out2.String(), err)
	}

	// 3. --insecure-tls also succeeds against self-signed HTTPS panel.
	var out3, err3 bytes.Buffer
	code = run([]string{"--server", ts.URL, "--insecure-tls", "--json", "health"}, strings.NewReader(""), &out3, &err3)
	if code != 0 {
		t.Fatalf("expected --insecure-tls to succeed, got code=%d stderr=%s", code, err3.String())
	}
}
