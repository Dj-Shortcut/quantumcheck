package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptest"
	"net/http"
	"strings"
	"testing"
	"time"
)

func startServer(t *testing.T, curves []tls.CurveID, maxVer uint16) string {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	ts.TLS = &tls.Config{CurvePreferences: curves, MaxVersion: maxVer}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(ts.URL, "https://"))
	return port
}

func scan(t *testing.T, port string) *ScanResult {
	s := &Scanner{Port: port, Timeout: 3 * time.Second, AllowPrivate: true}
	return s.Scan(context.Background(), "localhost")
}

func TestReady(t *testing.T) {
	r := scan(t, startServer(t, nil, 0))
	if r.Verdict != "ready" || !r.TLS13 || r.Negotiated.Group != "X25519MLKEM768" {
		t.Fatalf("got %+v %+v", r, r.Negotiated)
	}
	t.Logf("score=%d groups=%+v", r.Score, r.Groups)
}

func TestClassicalOnly(t *testing.T) {
	r := scan(t, startServer(t, []tls.CurveID{tls.X25519, tls.CurveP256}, 0))
	if r.Verdict != "not_ready" || !r.TLS13 {
		t.Fatalf("got %+v", r)
	}
	for _, g := range r.Groups {
		if g.PostQuantum && g.Supported {
			t.Fatalf("pq should be unsupported: %+v", g)
		}
	}
}

func TestTLS12Only(t *testing.T) {
	r := scan(t, startServer(t, nil, tls.VersionTLS12))
	if r.Verdict != "not_ready" || r.TLS13 || r.Negotiated.Version != "TLS 1.2" {
		t.Fatalf("got %+v", r)
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{"https://Example.com/x?y": "example.com", "example.com:443": "example.com", "sub.example.nl.": "sub.example.nl"} {
		got, err := NormalizeDomain(in)
		if err != nil || got != want {
			t.Errorf("%q -> %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "localhost", "1.2.3.4", "a..b", "-a.com", "exa mple.com"} {
		if _, err := NormalizeDomain(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestRefusesPrivate(t *testing.T) {
	s := &Scanner{Port: "443", Timeout: time.Second}
	r := s.Scan(context.Background(), "localhost")
	if r.Reachable || r.Error == "" {
		t.Fatalf("expected refusal, got %+v", r)
	}
}
