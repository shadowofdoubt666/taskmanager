package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shadowofdoubt666/taskmanager/internal/auth"
	"github.com/shadowofdoubt666/taskmanager/internal/config"
	"github.com/shadowofdoubt666/taskmanager/internal/db"
	"github.com/shadowofdoubt666/taskmanager/internal/security"
	"github.com/shadowofdoubt666/taskmanager/internal/web"
)

const (
	oauthCookieName   = "tm_oauth_state"
	maxTaskBodyBytes  = 4096
	maxSmallBodyBytes = 1024
)

type Server struct {
	cfg     *config.Config
	store   *db.Store
	oidc    *auth.GoogleOIDC
	web     *web.Handler
	ips     *security.IPExtractor
	audit   *security.AuditLogger
	handler http.Handler

	authIPLimiter      *security.RateLimiter
	readIPLimiter      *security.RateLimiter
	readUserLimiter    *security.RateLimiter
	writeIPLimiter     *security.RateLimiter
	writeUserLimiter   *security.RateLimiter
	accountUserLimiter *security.RateLimiter
}

func NewServer(cfg *config.Config, store *db.Store, oidc *auth.GoogleOIDC, webHandler *web.Handler, logger *slog.Logger) *Server {
	s := &Server{
		cfg:                cfg,
		store:              store,
		oidc:               oidc,
		web:                webHandler,
		ips:                security.NewIPExtractor(cfg.TrustedProxy, cfg.TrustCFHeader),
		audit:              security.NewAuditLogger(logger, cfg.SessionSecret),
		authIPLimiter:      security.NewRateLimiter(10, 5, 4096),
		readIPLimiter:      security.NewRateLimiter(240, 40, 8192),
		readUserLimiter:    security.NewRateLimiter(120, 30, 8192),
		writeIPLimiter:     security.NewRateLimiter(120, 30, 8192),
		writeUserLimiter:   security.NewRateLimiter(60, 20, 8192),
		accountUserLimiter: security.NewRateLimiter(0.5, 5, 4096), // 5 per 10 min
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /manifest.webmanifest", s.web.ServeManifest)
	mux.HandleFunc("GET /sw.js", s.web.ServeSW)

	mux.HandleFunc("GET /auth/google/start", s.handleGoogleStart)
	mux.HandleFunc("GET /auth/google/callback", s.handleGoogleCallback)
	mux.HandleFunc("POST /auth/logout", s.handleLogout)
	mux.HandleFunc("POST /auth/logout-all", s.handleLogoutAll)

	mux.HandleFunc("GET /api/me", s.handleMe)
	mux.HandleFunc("DELETE /api/account", s.handleDeleteAccount)

	mux.HandleFunc("GET /api/tasks", s.handleListTasks)
	mux.HandleFunc("POST /api/tasks", s.handleCreateTask)
	mux.HandleFunc("DELETE /api/tasks/completed", s.handleClearCompleted)
	mux.HandleFunc("PATCH /api/tasks/{id}", s.handleUpdateTask)
	mux.HandleFunc("DELETE /api/tasks/{id}", s.handleDeleteTask)

	mux.HandleFunc("GET /", s.web.ServeSPA)

	var h http.Handler = mux
	if cfg.BasePath != "" {
		h = s.stripBasePath(h)
	}
	h = security.SecurityHeaders(security.HeaderPolicy{
		PublicHTTPS:   cfg.PublicHTTPS,
		AllowCDNFonts: cfg.AllowCDNFonts,
	}, h)
	h = security.ConcurrencyLimit(64, h)
	s.handler = h
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

func (s *Server) stripBasePath(next http.Handler) http.Handler {
	prefix := s.cfg.BasePath
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == prefix {
			http.Redirect(w, r, prefix+"/", http.StatusPermanentRedirect)
			return
		}
		if strings.HasPrefix(r.URL.Path, prefix+"/") {
			r2 := r.Clone(r.Context())
			r2.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
			if r2.URL.RawPath != "" {
				r2.URL.RawPath = strings.TrimPrefix(r2.URL.RawPath, prefix)
			}
			next.ServeHTTP(w, r2)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	if err := s.store.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleGoogleStart(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	ip := s.ips.ClientIP(r)
	if !s.authIPLimiter.Allow(ip) {
		s.audit.Event("auth_rate_limited", http.StatusTooManyRequests, ip, "", "start")
		http.Redirect(w, r, s.appURL("/?auth_error=rate_limited"), http.StatusFound)
		return
	}

	authURL, signedState, err := s.oidc.StartAuth()
	if err != nil {
		s.audit.Event("auth_start_error", http.StatusInternalServerError, ip, "", "state_gen")
		http.Redirect(w, r, s.appURL("/?auth_error=failed"), http.StatusFound)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     oauthCookieName,
		Value:    signedState,
		Path:     s.cfg.OAuthCookiePath(),
		MaxAge:   int(auth.OAuthStateTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.cfg.PublicHTTPS,
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	ip := s.ips.ClientIP(r)

	// Always clear one-time OAuth state cookie immediately.
	s.clearOAuthCookie(w)

	if !s.authIPLimiter.Allow(ip) {
		s.audit.Event("auth_rate_limited", http.StatusTooManyRequests, ip, "", "callback")
		http.Redirect(w, r, s.appURL("/?auth_error=rate_limited"), http.StatusFound)
		return
	}

	if errParam := strings.TrimSpace(r.URL.Query().Get("error")); errParam != "" {
		code := "failed"
		if errParam == "access_denied" {
			code = "cancelled"
		}
		s.audit.Event("auth_provider_error", http.StatusFound, ip, "", code)
		http.Redirect(w, r, s.appURL("/?auth_error="+code), http.StatusFound)
		return
	}

	stateCookie, err := r.Cookie(oauthCookieName)
	if err != nil || stateCookie.Value == "" {
		s.audit.Event("auth_invalid_state", http.StatusFound, ip, "", "missing_cookie")
		http.Redirect(w, r, s.appURL("/?auth_error=invalid_state"), http.StatusFound)
		return
	}
	st, err := s.oidc.OpenState(stateCookie.Value)
	if err != nil {
		s.audit.Event("auth_invalid_state", http.StatusFound, ip, "", "bad_cookie")
		http.Redirect(w, r, s.appURL("/?auth_error=invalid_state"), http.StatusFound)
		return
	}

	gotState := r.URL.Query().Get("state")
	if subtle.ConstantTimeCompare([]byte(gotState), []byte(st.State)) != 1 {
		s.audit.Event("auth_invalid_state", http.StatusFound, ip, "", "state_mismatch")
		http.Redirect(w, r, s.appURL("/?auth_error=invalid_state"), http.StatusFound)
		return
	}

	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		s.audit.Event("auth_invalid_state", http.StatusFound, ip, "", "missing_code")
		http.Redirect(w, r, s.appURL("/?auth_error=invalid_state"), http.StatusFound)
		return
	}

	ident, err := s.oidc.ExchangeAndVerify(r.Context(), code, st.Verifier, st.Nonce)
	if err != nil {
		s.audit.Event("auth_verify_failed", http.StatusFound, ip, "", "oidc_exchange")
		http.Redirect(w, r, s.appURL("/?auth_error=failed"), http.StatusFound)
		return
	}

	user, created, err := s.store.UpsertGoogleUser(
		r.Context(),
		ident.Sub,
		ident.Email,
		ident.Name,
		s.cfg.AllowRegistration,
		s.cfg.IsAdminEmail(ident.Email),
		s.cfg.MaxTotalUsers,
	)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrRegistrationClosed):
			s.audit.Event("auth_registration_closed", http.StatusForbidden, ip, "", "")
			http.Redirect(w, r, s.appURL("/?auth_error=registration_closed"), http.StatusFound)
		case errors.Is(err, db.ErrMaxUsersReached), errors.Is(err, db.ErrDBFull):
			s.audit.Event("auth_capacity_limit", http.StatusServiceUnavailable, ip, "", "")
			http.Redirect(w, r, s.appURL("/?auth_error=user_limit"), http.StatusFound)
		default:
			s.audit.Event("auth_user_error", http.StatusInternalServerError, ip, "", "")
			http.Redirect(w, r, s.appURL("/?auth_error=failed"), http.StatusFound)
		}
		return
	}

	rawToken, _, expiresAt, err := s.store.CreateSession(r.Context(), user.ID, s.cfg.MaxSessionsPerUser)
	if err != nil {
		s.audit.Event("auth_session_error", http.StatusInternalServerError, ip, user.ID, "")
		http.Redirect(w, r, s.appURL("/?auth_error=failed"), http.StatusFound)
		return
	}

	s.setSessionCookie(w, rawToken, expiresAt)
	detail := "login"
	if created {
		detail = "signup"
	}
	s.audit.Event("auth_success", http.StatusFound, ip, user.ID, detail)
	http.Redirect(w, r, s.appURL("/"), http.StatusFound)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	ip := s.ips.ClientIP(r)
	if !s.readIPLimiter.Allow(ip) {
		s.writeRateLimited(w, ip, "", "me_ip")
		return
	}
	sess, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if !s.readUserLimiter.Allow(sess.User.ID) {
		s.writeRateLimited(w, ip, sess.User.ID, "me_user")
		return
	}

	csrf := ""
	if !sess.IsAPIToken {
		csrf = security.ComputeCSRFToken(s.cfg.SessionSecret, sess.TokenHash)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":          sess.User.ID,
			"email":       sess.User.Email,
			"displayName": sess.User.DisplayName,
		},
		"csrfToken": csrf,
		"limits": map[string]int{
			"maxTasks":       s.cfg.MaxTasksPerUser,
			"maxTitleLength": s.cfg.MaxTitleLength,
		},
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	ip := s.ips.ClientIP(r)
	sess, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.requireCSRF(w, r, sess, ip) {
		return
	}
	if c, err := r.Cookie(s.cfg.SessionCookieName()); err == nil {
		_ = s.store.DeleteSession(r.Context(), c.Value)
	}
	s.clearSessionCookie(w)
	s.audit.Event("logout", http.StatusNoContent, ip, sess.User.ID, "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleLogoutAll(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	ip := s.ips.ClientIP(r)
	sess, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.requireCSRF(w, r, sess, ip) {
		return
	}
	if !s.accountUserLimiter.Allow(sess.User.ID) {
		s.writeRateLimited(w, ip, sess.User.ID, "logout_all")
		return
	}
	if _, err := s.store.DeleteAllSessions(r.Context(), sess.User.ID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to sign out sessions"})
		return
	}
	s.clearSessionCookie(w)
	s.audit.Event("logout_all", http.StatusNoContent, ip, sess.User.ID, "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	ip := s.ips.ClientIP(r)
	sess, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.requireCSRF(w, r, sess, ip) {
		return
	}
	if !s.accountUserLimiter.Allow(sess.User.ID) {
		s.writeRateLimited(w, ip, sess.User.ID, "delete_account")
		return
	}
	if err := s.store.DeleteUser(r.Context(), sess.User.ID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to delete account"})
		return
	}
	s.clearSessionCookie(w)
	s.audit.Event("account_deleted", http.StatusNoContent, ip, sess.User.ID, "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	w.Header().Set("Vary", "Cookie, Authorization")
	ip := s.ips.ClientIP(r)
	if !s.readIPLimiter.Allow(ip) {
		s.writeRateLimited(w, ip, "", "tasks_read_ip")
		return
	}
	sess, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if !s.readUserLimiter.Allow(sess.User.ID) {
		s.writeRateLimited(w, ip, sess.User.ID, "tasks_read_user")
		return
	}

	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm != "" {
		ver, err := s.store.GetTasksVersion(r.Context(), sess.User.ID)
		if err == nil {
			etag := formatVersionETag(ver)
			if etagMatches(inm, etag) {
				w.Header().Set("ETag", etag)
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}

	version, tasks, err := s.store.ListTasks(r.Context(), sess.User.ID)
	if err != nil {
		s.audit.Event("tasks_list_error", http.StatusInternalServerError, ip, sess.User.ID, "decrypt_or_db")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load tasks"})
		return
	}

	w.Header().Set("ETag", formatVersionETag(version))
	writeJSON(w, http.StatusOK, map[string]any{
		"version": version,
		"tasks":   tasks,
	})
}

func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	ip := s.ips.ClientIP(r)
	if !s.writeIPLimiter.Allow(ip) {
		s.writeRateLimited(w, ip, "", "tasks_write_ip")
		return
	}
	sess, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if !s.requireCSRF(w, r, sess, ip) {
		return
	}
	if !s.writeUserLimiter.Allow(sess.User.ID) {
		s.writeRateLimited(w, ip, sess.User.ID, "tasks_write_user")
		return
	}

	var req struct {
		Title string `json:"title"`
	}
	if !decodeStrictJSON(w, r, maxTaskBodyBytes, &req) {
		return
	}

	title, err := validateTitle(req.Title, s.cfg.MaxTitleLength)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	task, version, err := s.store.CreateTask(r.Context(), sess.User.ID, title, s.cfg.MaxTasksPerUser)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrTaskQuotaExceeded):
			s.audit.Event("task_quota_exceeded", http.StatusConflict, ip, sess.User.ID, "")
			writeJSON(w, http.StatusConflict, map[string]string{"error": "task limit reached"})
		case errors.Is(err, db.ErrDBFull):
			s.audit.Event("db_ceiling_reached", http.StatusServiceUnavailable, ip, sess.User.ID, "")
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "storage capacity reached"})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create task"})
		}
		return
	}

	w.Header().Set("ETag", formatVersionETag(version))
	writeJSON(w, http.StatusCreated, map[string]any{
		"version": version,
		"task":    task,
	})
}

func (s *Server) handleUpdateTask(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	ip := s.ips.ClientIP(r)
	if !s.writeIPLimiter.Allow(ip) {
		s.writeRateLimited(w, ip, "", "tasks_write_ip")
		return
	}
	sess, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if !s.requireCSRF(w, r, sess, ip) {
		return
	}
	if !s.writeUserLimiter.Allow(sess.User.ID) {
		s.writeRateLimited(w, ip, sess.User.ID, "tasks_write_user")
		return
	}

	taskID := r.PathValue("id")
	if !isValidHexID(taskID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "task not found"})
		return
	}

	var req struct {
		Title     *string `json:"title"`
		Completed *bool   `json:"completed"`
	}
	if !decodeStrictJSON(w, r, maxTaskBodyBytes, &req) {
		return
	}
	if req.Title == nil && req.Completed == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least one field (title or completed) is required"})
		return
	}

	var cleanTitle *string
	if req.Title != nil {
		t, err := validateTitle(*req.Title, s.cfg.MaxTitleLength)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		cleanTitle = &t
	}

	task, version, err := s.store.UpdateTask(r.Context(), sess.User.ID, taskID, cleanTitle, req.Completed)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "task not found"})
		case errors.Is(err, db.ErrDBFull):
			s.audit.Event("db_ceiling_reached", http.StatusServiceUnavailable, ip, sess.User.ID, "")
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "storage capacity reached"})
		default:
			s.audit.Event("task_update_error", http.StatusInternalServerError, ip, sess.User.ID, "")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update task"})
		}
		return
	}

	w.Header().Set("ETag", formatVersionETag(version))
	writeJSON(w, http.StatusOK, map[string]any{
		"version": version,
		"task":    task,
	})
}

func (s *Server) handleDeleteTask(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	ip := s.ips.ClientIP(r)
	if !s.writeIPLimiter.Allow(ip) {
		s.writeRateLimited(w, ip, "", "tasks_write_ip")
		return
	}
	sess, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if !s.requireCSRF(w, r, sess, ip) {
		return
	}
	if !s.writeUserLimiter.Allow(sess.User.ID) {
		s.writeRateLimited(w, ip, sess.User.ID, "tasks_write_user")
		return
	}

	taskID := r.PathValue("id")
	if !isValidHexID(taskID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "task not found"})
		return
	}

	version, err := s.store.DeleteTask(r.Context(), sess.User.ID, taskID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "task not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to delete task"})
		return
	}

	w.Header().Set("ETag", formatVersionETag(version))
	writeJSON(w, http.StatusOK, map[string]any{
		"version": version,
	})
}

func (s *Server) handleClearCompleted(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	ip := s.ips.ClientIP(r)
	if !s.writeIPLimiter.Allow(ip) {
		s.writeRateLimited(w, ip, "", "tasks_write_ip")
		return
	}
	sess, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if !s.requireCSRF(w, r, sess, ip) {
		return
	}
	if !s.writeUserLimiter.Allow(sess.User.ID) {
		s.writeRateLimited(w, ip, sess.User.ID, "tasks_write_user")
		return
	}

	deletedCount, version, err := s.store.ClearCompletedTasks(r.Context(), sess.User.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to clear completed tasks"})
		return
	}

	w.Header().Set("ETag", formatVersionETag(version))
	writeJSON(w, http.StatusOK, map[string]any{
		"version":      version,
		"deletedCount": deletedCount,
	})
}

func parseBearerToken(r *http.Request) (string, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) < 8 || !strings.EqualFold(hdr[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(hdr[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) (*db.SessionInfo, bool) {
	if bearer, hasBearer := parseBearerToken(r); hasBearer {
		if len(s.cfg.APIToken) == 0 || subtle.ConstantTimeCompare([]byte(bearer), s.cfg.APIToken) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid api token"})
			return nil, false
		}
		user, err := s.store.GetUserByEmail(r.Context(), s.cfg.APITokenUserEmail)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "user lookup failed"})
			return nil, false
		}
		if user == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "api token user not found"})
			return nil, false
		}
		return &db.SessionInfo{
			User:       *user,
			IsAPIToken: true,
		}, true
	}
	return s.requireSession(w, r)
}

func (s *Server) requireSession(w http.ResponseWriter, r *http.Request) (*db.SessionInfo, bool) {
	if _, hasBearer := parseBearerToken(r); hasBearer {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "bearer token not permitted on this endpoint"})
		return nil, false
	}
	c, err := r.Cookie(s.cfg.SessionCookieName())
	if err != nil || c.Value == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return nil, false
	}
	sess, refreshed, err := s.store.GetSessionUser(r.Context(), c.Value)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "session lookup failed"})
		return nil, false
	}
	if sess == nil {
		s.clearSessionCookie(w)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return nil, false
	}
	if refreshed {
		s.setSessionCookie(w, c.Value, time.Now().Add(db.SessionTTL))
	}
	return sess, true
}

func (s *Server) requireCSRF(w http.ResponseWriter, r *http.Request, sess *db.SessionInfo, ip string) bool {
	if sess.IsAPIToken {
		return true
	}
	expected := security.ComputeCSRFToken(s.cfg.SessionSecret, sess.TokenHash)
	if !security.VerifyCSRF(r, s.cfg.PublicOrigin, expected) {
		s.audit.Event("csrf_rejected", http.StatusForbidden, ip, sess.User.ID, r.Method+" "+r.URL.Path)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid csrf token or origin"})
		return false
	}
	return true
}

func (s *Server) writeRateLimited(w http.ResponseWriter, ip, userID, scope string) {
	s.audit.Event("rate_limited", http.StatusTooManyRequests, ip, userID, scope)
	w.Header().Set("Retry-After", "10")
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many requests"})
}

func (s *Server) setSessionCookie(w http.ResponseWriter, rawToken string, expiresAt time.Time) {
	maxAge := int(time.Until(expiresAt).Seconds())
	if maxAge < 60 {
		maxAge = int(db.SessionTTL.Seconds())
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.SessionCookieName(),
		Value:    rawToken,
		Path:     s.cfg.SessionCookiePath(),
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.cfg.PublicHTTPS,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.SessionCookieName(),
		Value:    "",
		Path:     s.cfg.SessionCookiePath(),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.PublicHTTPS,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearOAuthCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     oauthCookieName,
		Value:    "",
		Path:     s.cfg.OAuthCookiePath(),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.PublicHTTPS,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) appURL(relPath string) string {
	if s.cfg.BasePath == "" {
		return relPath
	}
	return s.cfg.BasePath + relPath
}

func setNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct != "" {
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || mediaType != "application/json" {
			writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "content-type must be application/json"})
			return false
		}
	} else {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "content-type must be application/json"})
		return false
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
			return false
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unexpected trailing json content"})
		return false
	}
	return true
}

func validateTitle(raw string, maxLen int) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("task title cannot be empty")
	}
	if !utf8.ValidString(s) {
		return "", errors.New("task title must be valid utf-8")
	}
	count := 0
	for _, r := range s {
		if unicode.IsControl(r) || isBidiControl(r) {
			return "", errors.New("task title contains forbidden control characters")
		}
		count++
		if count > maxLen {
			return "", fmt.Errorf("task title exceeds %d characters", maxLen)
		}
	}
	return s, nil
}

func isBidiControl(r rune) bool {
	return r == 0x061C ||
		r == 0x200E || r == 0x200F ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069)
}

func isValidHexID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func formatVersionETag(version int64) string {
	return `"v` + strconv.FormatInt(version, 10) + `"`
}

func etagMatches(ifNoneMatch, currentETag string) bool {
	for _, part := range strings.Split(ifNoneMatch, ",") {
		p := strings.TrimSpace(part)
		if p == "*" {
			return true
		}
		p = strings.TrimPrefix(p, "W/")
		if p == currentETag {
			return true
		}
	}
	return false
}
