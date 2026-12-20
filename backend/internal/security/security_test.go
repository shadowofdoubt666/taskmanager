package security

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestSecurityHeadersStrictCSP(t *testing.T) {
	h := SecurityHeaders(HeaderPolicy{PublicHTTPS: true, AllowCDNFonts: false}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))

	csp := rr.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "img-src 'self' data:") {
		t.Fatalf("unexpected CSP: %s", csp)
	}
	if strings.Contains(csp, "googleusercontent") || strings.Contains(csp, "jsdelivr") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("CSP unexpectedly loose: %s", csp)
	}
	if rr.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("missing X-Frame-Options: DENY")
	}
	if rr.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("missing Referrer-Policy: no-referrer")
	}
	if rr.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Fatal("missing CORP")
	}
	if rr.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("missing HSTS on PublicHTTPS=true")
	}
}

func TestVerifyCSRF(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	tok := ComputeCSRFToken(secret, []byte("session-hash-1"))

	req := httptest.NewRequest(http.MethodPost, "/api/tasks", nil)
	req.Header.Set("Origin", "https://tasks.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", tok)

	if !VerifyCSRF(req, "https://tasks.example.com", tok) {
		t.Fatal("expected valid CSRF")
	}

	// Cross-site Sec-Fetch-Site must fail
	bad := req.Clone(req.Context())
	bad.Header.Set("Sec-Fetch-Site", "cross-site")
	if VerifyCSRF(bad, "https://tasks.example.com", tok) {
		t.Fatal("expected cross-site to fail")
	}

	// Wrong Origin must fail
	bad = req.Clone(req.Context())
	bad.Header.Set("Origin", "https://evil.example.com")
	if VerifyCSRF(bad, "https://tasks.example.com", tok) {
		t.Fatal("expected wrong Origin to fail")
	}

	// Bad Referer when Origin missing must fail
	bad = httptest.NewRequest(http.MethodPost, "/api/tasks", nil)
	bad.Header.Set("Referer", "https://evil.example.com/page")
	bad.Header.Set("X-CSRF-Token", tok)
	if VerifyCSRF(bad, "https://tasks.example.com", tok) {
		t.Fatal("expected wrong Referer to fail")
	}

	// Wrong token must fail
	bad = req.Clone(req.Context())
	bad.Header.Set("X-CSRF-Token", "wrong")
	if VerifyCSRF(bad, "https://tasks.example.com", tok) {
		t.Fatal("expected wrong CSRF token to fail")
	}
}

func TestIPExtractorAntiSpoof(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.10/32")}
	ex := NewIPExtractor(trusted, false)

	// Untrusted peer cannot spoof X-Real-IP
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.5:12345"
	req.Header.Set("X-Real-IP", "1.2.3.4")
	if got := ex.ClientIP(req); got != "198.51.100.5" {
		t.Fatalf("expected peer IP 198.51.100.5, got %s", got)
	}

	// Trusted proxy X-Real-IP is honored
	req.RemoteAddr = "10.0.0.10:54321"
	if got := ex.ClientIP(req); got != "1.2.3.4" {
		t.Fatalf("expected trusted X-Real-IP 1.2.3.4, got %s", got)
	}
}

func TestRateLimiterBoundsAndLimit(t *testing.T) {
	rl := NewRateLimiter(60, 2, 64)
	if !rl.Allow("k1") || !rl.Allow("k1") {
		t.Fatal("expected burst 2 to pass")
	}
	if rl.Allow("k1") {
		t.Fatal("expected 3rd immediate request to be rejected")
	}
	for i := 0; i < 200; i++ {
		rl.Allow(strings.Repeat("x", 4) + string(rune(i+33)))
	}
	if rl.Len() > 64 {
		t.Fatalf("expected bounded len <= 64, got %d", rl.Len())
	}
}
