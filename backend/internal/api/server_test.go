package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shadowofdoubt666/taskmanager/internal/auth"
	"github.com/shadowofdoubt666/taskmanager/internal/config"
	tmcrypto "github.com/shadowofdoubt666/taskmanager/internal/crypto"
	"github.com/shadowofdoubt666/taskmanager/internal/db"
	"github.com/shadowofdoubt666/taskmanager/internal/security"
	"github.com/shadowofdoubt666/taskmanager/internal/web"
)

type testEnv struct {
	srv   *Server
	store *db.Store
	cfg   *config.Config
}

func newTestEnv(t *testing.T, basePath string) *testEnv {
	t.Helper()
	sessionSecret := make([]byte, 32)
	encKey := make([]byte, 32)
	_, _ = rand.Read(sessionSecret)
	_, _ = rand.Read(encKey)

	cfg := &config.Config{
		ListenAddr:         ":8080",
		BasePath:           basePath,
		PublicURL:          "https://tasks.example.com" + basePath,
		PublicOrigin:       "https://tasks.example.com",
		PublicHTTPS:        true,
		DBPath:             filepath.Join(t.TempDir(), "tasks.db"),
		DBMaxSizeMB:        64,
		SessionSecret:      sessionSecret,
		DataEncryptionKey:  encKey,
		GoogleClientID:     "client-id",
		GoogleClientSecret: "client-secret",
		AllowRegistration:  true,
		AdminEmails:        map[string]struct{}{},
		MaxTasksPerUser:    500,
		MaxTitleLength:     300,
		MaxSessionsPerUser: 10,
		MaxTotalUsers:      5000,
		AllowCDNFonts:      false,
	}

	cipher, err := tmcrypto.NewTaskCipher(cfg.DataEncryptionKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(cfg.DBPath, cfg.DBMaxSizeMB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	store := db.NewStore(d, cipher)
	oidc := auth.NewGoogleOIDC(cfg.GoogleClientID, cfg.GoogleClientSecret, cfg.OAuthRedirectURI(), cfg.SessionSecret)
	webHandler := web.NewHandler(cfg.BasePath)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	srv := NewServer(cfg, store, oidc, webHandler, logger)
	return &testEnv{srv: srv, store: store, cfg: cfg}
}

func (e *testEnv) createAuthedUser(t *testing.T, sub, email string) (cookie *http.Cookie, csrf string, userID string) {
	t.Helper()
	u, _, err := e.store.UpsertGoogleUser(context.Background(), sub, email, "User "+sub, true, false, 100)
	if err != nil {
		t.Fatal(err)
	}
	rawTok, hash, _, err := e.store.CreateSession(context.Background(), u.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: e.cfg.SessionCookieName(), Value: rawTok},
		security.ComputeCSRFToken(e.cfg.SessionSecret, hash),
		u.ID
}

func TestEndToEndTasksCRUDETagAndCSRF(t *testing.T) {
	env := newTestEnv(t, "/taskmanager")
	cookie, csrf, _ := env.createAuthedUser(t, "sub-1", "u1@example.com")

	// Unauthenticated request gets 401
	rr := httptest.NewRecorder()
	env.srv.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/tasks", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}

	// GET /api/me returns user and CSRF
	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	env.srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/me got %d", rr.Code)
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing Cache-Control: no-store on /api/me")
	}

	// POST /api/tasks without CSRF rejected with 403
	req = httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"title":"No CSRF"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://tasks.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	env.srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", rr.Code)
	}

	// POST /api/tasks with unknown field rejected with 400
	req = httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"title":"Ok","evil":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://tasks.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	env.srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown field, got %d", rr.Code)
	}

	// POST /api/tasks with control char rejected with 400
	req = httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"title":"bad\u0000text"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://tasks.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	env.srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on control char, got %d", rr.Code)
	}

	// POST /api/tasks oversized body rejected with 413
	big := `{"title":"` + strings.Repeat("a", 5000) + `"}`
	req = httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(big))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://tasks.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	env.srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized body, got %d", rr.Code)
	}

	// Valid POST /api/tasks
	req = httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"title":"Ship TaskManager 🚀"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://tasks.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	env.srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	var createdResp struct {
		Version int64   `json:"version"`
		Task    db.Task `json:"task"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &createdResp); err != nil {
		t.Fatal(err)
	}
	etag := rr.Header().Get("ETag")
	if etag != `"v2"` || createdResp.Task.Title != "Ship TaskManager 🚀" {
		t.Fatalf("unexpected create response: etag=%s resp=%+v", etag, createdResp)
	}

	// Conditional GET with matching ETag returns 304 Not Modified
	req = httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	req.AddCookie(cookie)
	req.Header.Set("If-None-Match", etag)
	rr = httptest.NewRecorder()
	env.srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", rr.Code)
	}

	// PATCH complete
	req = httptest.NewRequest(http.MethodPatch, "/api/tasks/"+createdResp.Task.ID, strings.NewReader(`{"completed":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://tasks.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	env.srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || rr.Header().Get("ETag") != `"v3"` {
		t.Fatalf("expected 200 ETag v3, got %d %s", rr.Code, rr.Header().Get("ETag"))
	}

	// Second user gets 404 on IDOR attempt
	cookie2, csrf2, _ := env.createAuthedUser(t, "sub-2", "u2@example.com")
	req = httptest.NewRequest(http.MethodDelete, "/api/tasks/"+createdResp.Task.ID, nil)
	req.Header.Set("Origin", "https://tasks.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", csrf2)
	req.AddCookie(cookie2)
	rr = httptest.NewRecorder()
	env.srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on IDOR delete, got %d", rr.Code)
	}

	// Clear completed for user 1
	req = httptest.NewRequest(http.MethodDelete, "/api/tasks/completed", nil)
	req.Header.Set("Origin", "https://tasks.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	env.srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(`"deletedCount":1`)) {
		t.Fatalf("unexpected clear completed: %d %s", rr.Code, rr.Body.String())
	}
}

func TestSubpathCookieIsolationAndAccountDeletion(t *testing.T) {
	env := newTestEnv(t, "/taskmanager")

	// OAuth start sets cookie strictly on Path=/taskmanager/auth
	rr := httptest.NewRecorder()
	env.srv.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/taskmanager/auth/google/start", nil))
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", rr.Code)
	}
	cookies := rr.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != oauthCookieName || cookies[0].Path != "/taskmanager/auth" || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("unexpected oauth cookie: %+v", cookies)
	}

	// Account deletion wipes session and clears cookie on Path=/taskmanager
	cookie, csrf, _ := env.createAuthedUser(t, "sub-del", "del@example.com")
	req := httptest.NewRequest(http.MethodDelete, "/api/account", nil)
	req.Header.Set("Origin", "https://tasks.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	env.srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on account delete, got %d", rr.Code)
	}
	cleared := rr.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Path != "/taskmanager" || cleared[0].MaxAge >= 0 {
		t.Fatalf("unexpected cleared session cookie: %+v", cleared)
	}

	// Subsequent request with old session cookie must get 401
	req = httptest.NewRequest(http.MethodGet, "/api/me", nil)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	env.srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after account delete, got %d", rr.Code)
	}
}

func TestAPITokenAuthAndRestrictions(t *testing.T) {
	env := newTestEnv(t, "/taskmanager")
	tokenVal := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	env.cfg.APIToken = []byte(tokenVal)
	env.cfg.APITokenUserEmail = "owner@example.com"

	doBearer := func(method, path, tok, payload string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(payload))
		if payload != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		rr := httptest.NewRecorder()
		env.srv.ServeHTTP(rr, r)
		return rr
	}

	// Valid token before user exists -> 401
	if rr := doBearer(http.MethodGet, "/api/tasks", tokenVal, ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 before user exists, got %d", rr.Code)
	}

	// Create matching user
	_, _, _ = env.createAuthedUser(t, "sub-owner", "owner@example.com")

	// Wrong token -> 401
	if rr := doBearer(http.MethodGet, "/api/tasks", "wrong-token-012345678901234567890123", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong token, got %d", rr.Code)
	}

	// GET /api/me with valid Bearer
	if rr := doBearer(http.MethodGet, "/api/me", tokenVal, ""); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/me with bearer, got %d: %s", rr.Code, rr.Body.String())
	}

	// CRUD via Bearer without cookie/CSRF
	rrCreate := doBearer(http.MethodPost, "/api/tasks", tokenVal, `{"title":"Buy coffee"}`)
	if rrCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201 create task via bearer, got %d: %s", rrCreate.Code, rrCreate.Body.String())
	}
	var createdResp struct {
		Version int64   `json:"version"`
		Task    db.Task `json:"task"`
	}
	if err := json.Unmarshal(rrCreate.Body.Bytes(), &createdResp); err != nil {
		t.Fatal(err)
	}

	rrPatch := doBearer(http.MethodPatch, "/api/tasks/"+createdResp.Task.ID, tokenVal, `{"completed":true}`)
	if rrPatch.Code != http.StatusOK {
		t.Fatalf("expected 200 patch task via bearer, got %d: %s", rrPatch.Code, rrPatch.Body.String())
	}

	rrList := doBearer(http.MethodGet, "/api/tasks", tokenVal, "")
	if rrList.Code != http.StatusOK || !strings.Contains(rrList.Body.String(), "Buy coffee") {
		t.Fatalf("expected 200 list tasks via bearer, got %d: %s", rrList.Code, rrList.Body.String())
	}

	rrDel := doBearer(http.MethodDelete, "/api/tasks/"+createdResp.Task.ID, tokenVal, "")
	if rrDel.Code != http.StatusOK {
		t.Fatalf("expected 200 delete task via bearer, got %d", rrDel.Code)
	}

	// Account-destructive & session endpoints must reject Bearer with 403
	for _, tc := range []struct{ method, path string }{
		{http.MethodDelete, "/api/account"},
		{http.MethodPost, "/auth/logout"},
		{http.MethodPost, "/auth/logout-all"},
	} {
		if rr := doBearer(tc.method, tc.path, tokenVal, ""); rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for bearer on %s %s, got %d", tc.method, tc.path, rr.Code)
		}
	}
}
