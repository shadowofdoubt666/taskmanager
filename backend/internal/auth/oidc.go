package auth

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultAuthEndpoint  = "https://accounts.google.com/o/oauth2/v2/auth"
	DefaultTokenEndpoint = "https://oauth2.googleapis.com/token"
	DefaultJWKSEndpoint  = "https://www.googleapis.com/oauth2/v3/certs"
	OAuthStateTTL        = 5 * time.Minute
)

var (
	ErrInvalidOAuthState = errors.New("invalid or expired oauth state")
	ErrInvalidIDToken    = errors.New("invalid google id token")
)

type GoogleIdentity struct {
	Sub   string
	Email string
	Name  string
}

type OAuthStatePayload struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Exp      int64  `json:"e"`
}

type GoogleOIDC struct {
	ClientID      string
	ClientSecret  string
	RedirectURI   string
	CookieSecret  []byte
	AuthEndpoint  string
	TokenEndpoint string
	JWKSEndpoint  string
	HTTPClient    *http.Client

	jwksMu        sync.RWMutex
	jwksKeys      map[string]*rsa.PublicKey
	jwksExpiresAt time.Time
	jwksLastFetch time.Time
	now           func() time.Time
}

func NewGoogleOIDC(clientID, clientSecret, redirectURI string, cookieSecret []byte) *GoogleOIDC {
	return &GoogleOIDC{
		ClientID:      clientID,
		ClientSecret:  clientSecret,
		RedirectURI:   redirectURI,
		CookieSecret:  cookieSecret,
		AuthEndpoint:  DefaultAuthEndpoint,
		TokenEndpoint: DefaultTokenEndpoint,
		JWKSEndpoint:  DefaultJWKSEndpoint,
		HTTPClient: &http.Client{
			Timeout: 8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		jwksKeys: make(map[string]*rsa.PublicKey),
		now:      time.Now,
	}
}

// StartAuth generates PKCE S256 parameters, builds the Google authorization URL
// requesting strictly openid/email/profile scopes (never Google Tasks),
// and returns an HMAC-signed opaque state cookie value.
func (g *GoogleOIDC) StartAuth() (authURL string, signedCookie string, err error) {
	state, err := randomURLToken(32)
	if err != nil {
		return "", "", err
	}
	nonce, err := randomURLToken(32)
	if err != nil {
		return "", "", err
	}
	verifier, err := randomURLToken(48)
	if err != nil {
		return "", "", err
	}

	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	payload := OAuthStatePayload{
		State:    state,
		Nonce:    nonce,
		Verifier: verifier,
		Exp:      g.now().Add(OAuthStateTTL).Unix(),
	}
	signedCookie, err = g.sealState(payload)
	if err != nil {
		return "", "", err
	}

	q := url.Values{}
	q.Set("client_id", g.ClientID)
	q.Set("redirect_uri", g.RedirectURI)
	q.Set("response_type", "code")
	q.Set("scope", "openid email profile")
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("prompt", "select_account")

	return g.AuthEndpoint + "?" + q.Encode(), signedCookie, nil
}

// OpenState verifies the HMAC signature and expiration of the stateless OAuth cookie.
func (g *GoogleOIDC) OpenState(signedCookie string) (*OAuthStatePayload, error) {
	parts := strings.Split(signedCookie, ".")
	if len(parts) != 2 {
		return nil, ErrInvalidOAuthState
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidOAuthState
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidOAuthState
	}
	mac := hmac.New(sha256.New, g.CookieSecret)
	mac.Write([]byte("tm-oauth-state-v1:"))
	mac.Write(rawPayload)
	expectedSig := mac.Sum(nil)
	if subtle.ConstantTimeCompare(gotSig, expectedSig) != 1 {
		return nil, ErrInvalidOAuthState
	}

	var p OAuthStatePayload
	if err := json.Unmarshal(rawPayload, &p); err != nil {
		return nil, ErrInvalidOAuthState
	}
	if p.State == "" || p.Nonce == "" || p.Verifier == "" || g.now().Unix() > p.Exp {
		return nil, ErrInvalidOAuthState
	}
	return &p, nil
}

func (g *GoogleOIDC) sealState(p OAuthStatePayload) (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, g.CookieSecret)
	mac.Write([]byte("tm-oauth-state-v1:"))
	mac.Write(raw)
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// ExchangeAndVerify exchanges the authorization code with PKCE code_verifier
// and cryptographically verifies the returned Google ID token against Google JWKS.
func (g *GoogleOIDC) ExchangeAndVerify(ctx context.Context, code, codeVerifier, expectedNonce string) (*GoogleIdentity, error) {
	form := url.Values{}
	form.Set("code", code)
	form.Set("client_id", g.ClientID)
	form.Set("client_secret", g.ClientSecret)
	form.Set("redirect_uri", g.RedirectURI)
	form.Set("grant_type", "authorization_code")
	form.Set("code_verifier", codeVerifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := g.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token exchange failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("google token endpoint returned status %d", resp.StatusCode)
	}

	var tokenResp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil || tokenResp.IDToken == "" {
		return nil, ErrInvalidIDToken
	}

	return g.VerifyIDToken(ctx, tokenResp.IDToken, expectedNonce)
}

func (g *GoogleOIDC) VerifyIDToken(ctx context.Context, rawJWT, expectedNonce string) (*GoogleIdentity, error) {
	segments := strings.Split(rawJWT, ".")
	if len(segments) != 3 {
		return nil, ErrInvalidIDToken
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(segments[0])
	if err != nil {
		return nil, ErrInvalidIDToken
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, ErrInvalidIDToken
	}
	if hdr.Alg != "RS256" || hdr.Kid == "" {
		return nil, fmt.Errorf("%w: unsupported algorithm or missing kid", ErrInvalidIDToken)
	}

	pubKey, err := g.getPublicKey(ctx, hdr.Kid)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidIDToken, err)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(segments[2])
	if err != nil {
		return nil, ErrInvalidIDToken
	}
	signingInput := segments[0] + "." + segments[1]
	digest := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return nil, fmt.Errorf("%w: signature mismatch", ErrInvalidIDToken)
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		return nil, ErrInvalidIDToken
	}
	var claims struct {
		Iss           string `json:"iss"`
		Aud           string `json:"aud"`
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
		Nonce         string `json:"nonce"`
		Exp           int64  `json:"exp"`
		Iat           int64  `json:"iat"`
	}
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, ErrInvalidIDToken
	}

	now := g.now().Unix()
	if claims.Iss != "https://accounts.google.com" && claims.Iss != "accounts.google.com" {
		return nil, fmt.Errorf("%w: bad issuer", ErrInvalidIDToken)
	}
	if subtle.ConstantTimeCompare([]byte(claims.Aud), []byte(g.ClientID)) != 1 {
		return nil, fmt.Errorf("%w: bad audience", ErrInvalidIDToken)
	}
	if claims.Exp <= now-30 || claims.Iat > now+60 {
		return nil, fmt.Errorf("%w: expired or future token", ErrInvalidIDToken)
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return nil, fmt.Errorf("%w: nonce mismatch", ErrInvalidIDToken)
	}
	if !claims.EmailVerified || strings.TrimSpace(claims.Sub) == "" || strings.TrimSpace(claims.Email) == "" {
		return nil, fmt.Errorf("%w: unverified or incomplete identity", ErrInvalidIDToken)
	}

	return &GoogleIdentity{
		Sub:   strings.TrimSpace(claims.Sub),
		Email: strings.ToLower(strings.TrimSpace(claims.Email)),
		Name:  truncateRunes(strings.TrimSpace(claims.Name), 100),
	}, nil
}

func (g *GoogleOIDC) getPublicKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	now := g.now()
	g.jwksMu.RLock()
	if now.Before(g.jwksExpiresAt) {
		if k, ok := g.jwksKeys[kid]; ok {
			g.jwksMu.RUnlock()
			return k, nil
		}
	}
	g.jwksMu.RUnlock()

	g.jwksMu.Lock()
	defer g.jwksMu.Unlock()

	now = g.now()
	if now.Before(g.jwksExpiresAt) {
		if k, ok := g.jwksKeys[kid]; ok {
			return k, nil
		}
	}
	if !g.jwksLastFetch.IsZero() && now.Sub(g.jwksLastFetch) < 30*time.Second {
		if k, ok := g.jwksKeys[kid]; ok {
			return k, nil
		}
		return nil, errors.New("unknown jwks kid")
	}

	keys, ttl, err := g.fetchJWKS(ctx)
	if err != nil {
		return nil, err
	}
	g.jwksKeys = keys
	g.jwksLastFetch = now
	g.jwksExpiresAt = now.Add(ttl)

	k, ok := g.jwksKeys[kid]
	if !ok {
		return nil, errors.New("kid not found in google jwks")
	}
	return k, nil
}

func (g *GoogleOIDC) fetchJWKS(ctx context.Context) (map[string]*rsa.PublicKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.JWKSEndpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := g.HTTPClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("jwks endpoint status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, 0, err
	}

	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, 0, err
	}

	out := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.Kid == "" || k.N == "" || k.E == "" {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eBytes) > 8 {
			continue
		}
		var eInt int
		for _, b := range eBytes {
			eInt = (eInt << 8) | int(b)
		}
		if eInt < 3 {
			continue
		}
		out[k.Kid] = &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: eInt,
		}
	}
	if len(out) == 0 {
		return nil, 0, errors.New("no valid rsa keys in jwks")
	}

	ttl := parseCacheMaxAge(resp.Header.Get("Cache-Control"))
	return out, ttl, nil
}

func parseCacheMaxAge(cc string) time.Duration {
	for _, part := range strings.Split(cc, ",") {
		part = strings.TrimSpace(strings.ToLower(part))
		if strings.HasPrefix(part, "max-age=") {
			if sec, err := strconv.Atoi(strings.TrimPrefix(part, "max-age=")); err == nil && sec >= 60 {
				if sec > 86400 {
					sec = 86400
				}
				return time.Duration(sec) * time.Second
			}
		}
	}
	return 30 * time.Minute
}

func randomURLToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}
