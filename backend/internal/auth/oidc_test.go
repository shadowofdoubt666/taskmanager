package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func signTestJWT(t *testing.T, priv *rsa.PrivateKey, alg, kid string, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	claimBytes, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(claimBytes)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestStartAndOpenState(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	g := NewGoogleOIDC("client-123", "secret-123", "https://tasks.example.com/auth/google/callback", secret)

	authURL, cookieVal, err := g.StartAuth()
	if err != nil {
		t.Fatalf("StartAuth failed: %v", err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("scope") != "openid email profile" {
		t.Fatalf("unexpected scope: %q", q.Get("scope"))
	}
	if q.Get("code_challenge_method") != "S256" {
		t.Fatalf("expected S256 PKCE, got %q", q.Get("code_challenge_method"))
	}

	p, err := g.OpenState(cookieVal)
	if err != nil {
		t.Fatalf("OpenState failed: %v", err)
	}
	if p.State != q.Get("state") || p.Nonce != q.Get("nonce") {
		t.Fatal("state/nonce mismatch between URL and cookie")
	}

	// Tampered cookie must fail.
	if _, err := g.OpenState(cookieVal + "x"); err == nil {
		t.Fatal("expected error for tampered state cookie")
	}

	// Expired cookie must fail.
	g.now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	if _, err := g.OpenState(cookieVal); err == nil {
		t.Fatal("expected error for expired state cookie")
	}
}

func TestVerifyIDTokenChecks(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	eBytes := big.NewInt(int64(priv.PublicKey.E)).Bytes()
	jwksDoc, _ := json.Marshal(map[string]any{
		"keys": []map[string]string{
			{
				"kty": "RSA",
				"kid": "k1",
				"n":   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(eBytes),
			},
		},
	})

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(jwksDoc)
	}))
	defer jwksSrv.Close()

	g := NewGoogleOIDC("client-123", "secret-123", "https://tasks.example.com/auth/google/callback", []byte("0123456789abcdef0123456789abcdef"))
	g.JWKSEndpoint = jwksSrv.URL

	now := time.Now().Unix()
	baseClaims := func() map[string]any {
		return map[string]any{
			"iss":            "https://accounts.google.com",
			"aud":            "client-123",
			"sub":            "google-sub-1",
			"email":          "User@Example.COM",
			"email_verified": true,
			"name":           "Test User",
			"nonce":          "nonce-xyz",
			"iat":            now - 10,
			"exp":            now + 300,
		}
	}

	validJWT := signTestJWT(t, priv, "RS256", "k1", baseClaims())
	id, err := g.VerifyIDToken(context.Background(), validJWT, "nonce-xyz")
	if err != nil {
		t.Fatalf("expected valid ID token, got %v", err)
	}
	if id.Email != "user@example.com" || id.Sub != "google-sub-1" || id.Name != "Test User" {
		t.Fatalf("unexpected identity: %+v", id)
	}

	// Bad audience
	c := baseClaims()
	c["aud"] = "other-client"
	if _, err := g.VerifyIDToken(context.Background(), signTestJWT(t, priv, "RS256", "k1", c), "nonce-xyz"); err == nil {
		t.Fatal("expected error for bad audience")
	}

	// Unverified email
	c = baseClaims()
	c["email_verified"] = false
	if _, err := g.VerifyIDToken(context.Background(), signTestJWT(t, priv, "RS256", "k1", c), "nonce-xyz"); err == nil {
		t.Fatal("expected error for unverified email")
	}

	// Wrong nonce
	if _, err := g.VerifyIDToken(context.Background(), validJWT, "wrong-nonce"); err == nil {
		t.Fatal("expected error for wrong nonce")
	}

	// Expired token
	c = baseClaims()
	c["exp"] = now - 120
	if _, err := g.VerifyIDToken(context.Background(), signTestJWT(t, priv, "RS256", "k1", c), "nonce-xyz"); err == nil {
		t.Fatal("expected error for expired token")
	}

	// Alg downgrade (none)
	if _, err := g.VerifyIDToken(context.Background(), signTestJWT(t, priv, "none", "k1", baseClaims()), "nonce-xyz"); err == nil {
		t.Fatal("expected error for alg=none")
	}

	// Redirect blocking check on HTTPClient
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.com", http.StatusFound)
	}))
	defer redirSrv.Close()
	g.TokenEndpoint = redirSrv.URL
	if _, err := g.ExchangeAndVerify(context.Background(), "code", "verifier", "nonce-xyz"); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected redirect to be rejected with status 302, got %v", err)
	}
}
