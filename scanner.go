package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Group describes a TLS 1.3 key exchange group we probe for.
type Group struct {
	ID          tls.CurveID `json:"-"`
	Code        uint16      `json:"code"`
	Name        string      `json:"name"`
	PostQuantum bool        `json:"postQuantum"`
}

var probeGroups = []Group{
	{tls.X25519MLKEM768, 0x11EC, "X25519MLKEM768", true},
	{tls.SecP256r1MLKEM768, 0x11EB, "SecP256r1MLKEM768", true},
	{tls.SecP384r1MLKEM1024, 0x11ED, "SecP384r1MLKEM1024", true},
	{tls.X25519, 0x001D, "X25519", false},
	{tls.CurveP256, 0x0017, "secp256r1 (P-256)", false},
}

type GroupResult struct {
	Group
	Supported bool   `json:"supported"`
	HRR       bool   `json:"helloRetryRequest"`
	Error     string `json:"error,omitempty"`
}

type CertInfo struct {
	Subject       string    `json:"subject"`
	Issuer        string    `json:"issuer"`
	KeyAlgorithm  string    `json:"keyAlgorithm"`
	SignatureAlg  string    `json:"signatureAlgorithm"`
	NotAfter      time.Time `json:"notAfter"`
	DaysLeft      int       `json:"daysLeft"`
	Valid         bool      `json:"valid"`
	ValidationErr string    `json:"validationError,omitempty"`
	PostQuantum   bool      `json:"postQuantum"`
}

type ScanResult struct {
	Domain       string        `json:"domain"`
	IP           string        `json:"ip"`
	ScannedAt    time.Time     `json:"scannedAt"`
	DurationMs   int64         `json:"durationMs"`
	Reachable    bool          `json:"reachable"`
	Error        string        `json:"error,omitempty"`
	TLS13        bool          `json:"tls13"`
	Negotiated   *Negotiated   `json:"negotiated,omitempty"`
	Groups       []GroupResult `json:"groups"`
	Certificate  *CertInfo     `json:"certificate,omitempty"`
	Verdict      string        `json:"verdict"` // ready | partial | not_ready | unreachable
	Score        int           `json:"score"`
}

// Negotiated is what the server picks when offered a modern client hello
// (comparable to a current Chrome/Firefox: hybrid PQ + classical shares).
type Negotiated struct {
	Version     string `json:"version"`
	CipherSuite string `json:"cipherSuite"`
	Group       string `json:"group"`
	GroupCode   uint16 `json:"groupCode"`
	PostQuantum bool   `json:"postQuantum"`
	HRR         bool   `json:"helloRetryRequest"`
	ALPN        string `json:"alpn,omitempty"`
}

var errBadDomain = errors.New("ongeldige domeinnaam")

// NormalizeDomain accepts things like "https://Example.com/path" and returns "example.com".
func NormalizeDomain(in string) (string, error) {
	s := strings.TrimSpace(strings.ToLower(in))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 || !strings.Contains(s, ".") {
		return "", errBadDomain
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", errors.New("vul een domeinnaam in, geen IP-adres")
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errBadDomain
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", errBadDomain
			}
		}
	}
	return s, nil
}

func isPublic(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "64:ff9b::/96", "2001:db8::/32"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Scanner holds settings; AllowPrivate is only for local tests.
type Scanner struct {
	Port         string
	Timeout      time.Duration
	AllowPrivate bool
	Roots        *x509.CertPool
}

func (s *Scanner) resolve(ctx context.Context, domain string) (netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", domain)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("domein niet gevonden in DNS")
	}
	var v6 netip.Addr
	for _, a := range addrs {
		if !s.AllowPrivate && !isPublic(a) {
			return netip.Addr{}, errors.New("dit domein wijst naar een intern of gereserveerd adres")
		}
		if a.Unmap().Is4() {
			return a.Unmap(), nil
		}
		if !v6.IsValid() {
			v6 = a
		}
	}
	return v6, nil
}

func (s *Scanner) handshake(ctx context.Context, ip netip.Addr, domain string, cfg *tls.Config) (*tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	d := &net.Dialer{}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), s.Port))
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	cfg.ServerName = domain
	cfg.InsecureSkipVerify = true // validated separately so we can still report on bad certs
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := conn.ConnectionState()
	return &st, nil
}

func groupName(id tls.CurveID) (string, bool) {
	for _, g := range probeGroups {
		if g.ID == id {
			return g.Name, g.PostQuantum
		}
	}
	return id.String(), false
}

func shortErr(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "handshake failure"), strings.Contains(msg, "illegal parameter"),
		strings.Contains(msg, "unsupported"), strings.Contains(msg, "insufficient security"),
		strings.Contains(msg, "protocol version"):
		return "geweigerd door server"
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline"):
		return "time-out"
	case strings.Contains(msg, "reset"), strings.Contains(msg, "EOF"):
		return "verbinding verbroken door server"
	case strings.Contains(msg, "refused"):
		return "verbinding geweigerd"
	}
	if len(msg) > 120 {
		msg = msg[:120]
	}
	return msg
}

func (s *Scanner) Scan(ctx context.Context, domain string) *ScanResult {
	start := time.Now()
	res := &ScanResult{Domain: domain, ScannedAt: start.UTC(), Verdict: "unreachable"}
	ip, err := s.resolve(ctx, domain)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.IP = ip.String()

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		defSt   *tls.ConnectionState
		defErr  error
		tls13ok bool
	)
	res.Groups = make([]GroupResult, len(probeGroups))

	wg.Add(2 + len(probeGroups))
	go func() { // what does a modern browser-like client get?
		defer wg.Done()
		st, err := s.handshake(ctx, ip, domain, &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", "http/1.1"},
		})
		mu.Lock()
		defSt, defErr = st, err
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		st, err := s.handshake(ctx, ip, domain, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13})
		mu.Lock()
		tls13ok = err == nil && st.Version == tls.VersionTLS13
		mu.Unlock()
	}()
	for i, g := range probeGroups {
		go func() {
			defer wg.Done()
			gr := GroupResult{Group: g}
			st, err := s.handshake(ctx, ip, domain, &tls.Config{
				MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{g.ID},
			})
			if err != nil {
				gr.Error = shortErr(err)
			} else {
				gr.Supported = st.CurveID == g.ID
				gr.HRR = st.HelloRetryRequest
			}
			mu.Lock()
			res.Groups[i] = gr
			mu.Unlock()
		}()
	}
	wg.Wait()

	res.TLS13 = tls13ok
	if defErr != nil && !tls13ok {
		res.Error = "geen TLS-verbinding mogelijk op poort " + s.Port + ": " + shortErr(defErr)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	res.Reachable = true
	if defSt != nil {
		name, pq := groupName(defSt.CurveID)
		res.Negotiated = &Negotiated{
			Version:     tls.VersionName(defSt.Version),
			CipherSuite: tls.CipherSuiteName(defSt.CipherSuite),
			Group:       name,
			GroupCode:   uint16(defSt.CurveID),
			PostQuantum: pq,
			HRR:         defSt.HelloRetryRequest,
			ALPN:        defSt.NegotiatedProtocol,
		}
		res.Certificate = s.certInfo(domain, defSt)
	}

	anyPQ := false
	for _, g := range res.Groups {
		if g.PostQuantum && g.Supported {
			anyPQ = true
		}
	}
	switch {
	case anyPQ && res.Negotiated != nil && res.Negotiated.PostQuantum:
		res.Verdict = "ready"
	case anyPQ:
		res.Verdict = "partial"
	default:
		res.Verdict = "not_ready"
	}
	res.Score = score(res)
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func score(r *ScanResult) int {
	sc := 0
	if r.TLS13 {
		sc += 20
	}
	for _, g := range r.Groups {
		if g.Supported && g.ID == tls.X25519MLKEM768 {
			sc += 40
		} else if g.Supported && g.PostQuantum {
			sc += 5
		}
	}
	if r.Negotiated != nil && r.Negotiated.PostQuantum {
		sc += 20
		if !r.Negotiated.HRR {
			sc += 5
		}
	}
	if r.Certificate != nil && r.Certificate.Valid {
		sc += 5
	}
	if sc > 100 {
		sc = 100
	}
	return sc
}

func (s *Scanner) certInfo(domain string, st *tls.ConnectionState) *CertInfo {
	if len(st.PeerCertificates) == 0 {
		return nil
	}
	leaf := st.PeerCertificates[0]
	ci := &CertInfo{
		Subject:      leaf.Subject.CommonName,
		Issuer:       strings.TrimSpace(leaf.Issuer.CommonName + " " + strings.Join(leaf.Issuer.Organization, " ")),
		KeyAlgorithm: keyDesc(leaf),
		SignatureAlg: leaf.SignatureAlgorithm.String(),
		NotAfter:     leaf.NotAfter.UTC(),
		DaysLeft:     int(time.Until(leaf.NotAfter).Hours() / 24),
	}
	if ci.Subject == "" && len(leaf.DNSNames) > 0 {
		ci.Subject = leaf.DNSNames[0]
	}
	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: domain, Intermediates: inter, Roots: s.Roots})
	ci.Valid = err == nil
	if err != nil {
		ci.ValidationErr = err.Error()
	}
	ci.PostQuantum = strings.Contains(strings.ToUpper(ci.KeyAlgorithm), "ML-DSA")
	return ci
}

func keyDesc(c *x509.Certificate) string {
	switch c.PublicKeyAlgorithm {
	case x509.RSA:
		if k, ok := c.PublicKey.(interface{ Size() int }); ok {
			return fmt.Sprintf("RSA %d bit", k.Size()*8)
		}
		return "RSA"
	case x509.ECDSA:
		if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok {
			return "ECDSA " + k.Curve.Params().Name
		}
		return "ECDSA"
	case x509.Ed25519:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}
