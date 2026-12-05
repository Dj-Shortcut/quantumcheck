package main

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

//go:embed web
var webFS embed.FS

type cacheEntry struct {
	res *ScanResult
	exp time.Time
}

type server struct {
	sc       *Scanner
	mu       sync.Mutex
	cache    map[string]cacheEntry
	inflight map[string]chan struct{}
	limiter  *limiter
	sem      chan struct{}
}

func main() {
	addr := ":" + env("PORT", "8080")
	s := &server{
		sc:       &Scanner{Port: "443", Timeout: 7 * time.Second},
		cache:    map[string]cacheEntry{},
		inflight: map[string]chan struct{}{},
		limiter:  newLimiter(12, time.Minute),
		sem:      make(chan struct{}, 20),
	}
	sub, _ := fs.Sub(webFS, "web")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/scan", s.handleScan)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	mux.Handle("GET /", http.FileServerFS(sub))
	log.Printf("QuantumCheck listening on %s", addr)
	srv := &http.Server{Addr: addr, Handler: secHeaders(mux), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 60 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func secHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
		h.ServeHTTP(w, r)
	})
}

func clientIP(r *http.Request) string {
	// Behind a reverse proxy (Fly, Render, Caddy) set TRUST_PROXY=1.
	if os.Getenv("TRUST_PROXY") == "1" {
		if v := r.Header.Get("CF-Connecting-IP"); v != "" {
			return v
		}
		if v := r.Header.Get("Fly-Client-IP"); v != "" {
			return v
		}
		if v := r.Header.Get("X-Forwarded-For"); v != "" {
			return strings.TrimSpace(strings.Split(v, ",")[0])
		}
	}
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (s *server) handleScan(w http.ResponseWriter, r *http.Request) {
	domain, err := NormalizeDomain(r.URL.Query().Get("domain"))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	fresh := r.URL.Query().Get("fresh") == "1"

	s.mu.Lock()
	if e, ok := s.cache[domain]; ok && time.Now().Before(e.exp) && !fresh {
		s.mu.Unlock()
		w.Header().Set("X-Cache", "hit")
		writeJSON(w, 200, e.res)
		return
	}
	s.mu.Unlock()

	if !s.limiter.allow(clientIP(r)) {
		writeJSON(w, 429, map[string]string{"error": "te veel scans, probeer het over een minuut opnieuw"})
		return
	}

	// collapse concurrent scans of the same domain
	s.mu.Lock()
	if ch, ok := s.inflight[domain]; ok {
		s.mu.Unlock()
		<-ch
		s.mu.Lock()
		e := s.cache[domain]
		s.mu.Unlock()
		if e.res != nil {
			writeJSON(w, 200, e.res)
			return
		}
		writeJSON(w, 500, map[string]string{"error": "scan mislukt"})
		return
	}
	ch := make(chan struct{})
	s.inflight[domain] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.inflight, domain)
		s.mu.Unlock()
		close(ch)
	}()

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-time.After(10 * time.Second):
		writeJSON(w, 503, map[string]string{"error": "het is even druk, probeer het zo opnieuw"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res := s.sc.Scan(ctx, domain)
	ttl := 10 * time.Minute
	if !res.Reachable {
		ttl = time.Minute
	}
	s.mu.Lock()
	s.cache[domain] = cacheEntry{res, time.Now().Add(ttl)}
	if len(s.cache) > 5000 {
		for k, e := range s.cache {
			if time.Now().After(e.exp) {
				delete(s.cache, k)
			}
		}
	}
	s.mu.Unlock()
	log.Printf("scan %s verdict=%s %dms", domain, res.Verdict, res.DurationMs)
	writeJSON(w, 200, res)
}

type limiter struct {
	mu     sync.Mutex
	n      int
	window time.Duration
	hits   map[string][]time.Time
}

func newLimiter(n int, window time.Duration) *limiter {
	return &limiter{n: n, window: window, hits: map[string][]time.Time{}}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	h := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if now.Sub(t) < l.window {
			h = append(h, t)
		}
	}
	if len(h) >= l.n {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, now)
	if len(l.hits) > 10000 {
		l.hits = map[string][]time.Time{}
	}
	return true
}
