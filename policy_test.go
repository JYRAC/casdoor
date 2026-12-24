package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Worker 側の test/db.test.ts と同じ入力
func TestSignVector(t *testing.T) {
	got := signPolicy(strings.Repeat("k", 32), "directus", "gate.example", "1800000000", strings.Repeat("a", 32), "GET", "/v1/policy")
	if got != "9f560b59a4d4b8104e32994cf9ec082a2a263a87c81fbe107ad20508080a693f" {
		t.Fatal(got)
	}
}

func TestLoadPolicy(t *testing.T) {
	body := `{"allow":[],"deny":[]}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
	defer srv.Close()
	c := PolicyConfig{URL: srv.URL, App: "directus", Key: strings.Repeat("k", 32)}
	load := func() (*Policy, error) { return loadPolicy(context.Background(), srv.Client(), c) }
	ip := netip.MustParseAddr("203.0.113.1")

	// 空は正しい結果（全員拒否）
	p, err := load()
	if err != nil || decide(p, ip, true, time.Now()).Reason != "not_in_allowlist" {
		t.Fatal(p, err)
	}
	body = `{"allow":[{"cidr":"203.0.113.1/32","expires":4000000000}],"deny":[]}`
	if p, err = load(); err != nil || !decide(p, ip, true, time.Now()).Allowed {
		t.Fatal(p, err)
	}
	for _, bad := range []string{`{}`, `{"allow":[],"deny":[{"cidr":"x","expires":null}]}`, `<html>`} {
		body = bad
		if _, err := load(); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}
