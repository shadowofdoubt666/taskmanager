package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
)

type HeaderPolicy struct {
	PublicHTTPS   bool
	AllowCDNFonts bool
}

// SecurityHeaders attaches strict OWASP defense-in-depth HTTP headers to every response.
func SecurityHeaders(policy HeaderPolicy, next http.Handler) http.Handler {
	fontSrc := "'self'"
	if policy.AllowCDNFonts {
		fontSrc = "'self' https://cdn.jsdelivr.net"
	}
	csp := strings.Join([]string{
		"default-src 'none'",
		"script-src 'self'",
		"style-src 'self'",
		"img-src 'self' data:",
		"font-src " + fontSrc,
		"connect-src 'self'",
		"manifest-src 'self'",
		"worker-src 'self'",
		"object-src 'none'",
		"frame-ancestors 'none'",
		"base-uri 'none'",
		"form-action 'self' https://accounts.google.com",
	}, "; ")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if policy.PublicHTTPS {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// ComputeCSRFToken derives a deterministic, session-bound CSRF token using HMAC-SHA256.
func ComputeCSRFToken(secret, sessionTokenHash []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("tm-csrf-v1:"))
	mac.Write(sessionTokenHash)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyCSRF validates Sec-Fetch-Site, Origin/Referer, and session-bound X-CSRF-Token.
func VerifyCSRF(r *http.Request, expectedOrigin, sessionCSRF string) bool {
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
		if sfs != "same-origin" {
			return false
		}
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if !strings.EqualFold(origin, expectedOrigin) {
			return false
		}
	} else if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return false
		}
		if !strings.EqualFold(u.Scheme+"://"+u.Host, expectedOrigin) {
			return false
		}
	}

	got := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
	if len(got) == 0 || len(sessionCSRF) == 0 || len(got) != len(sessionCSRF) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(sessionCSRF)) == 1
}
