package config

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	ListenAddr    string
	BasePath      string
	PublicURL     string
	PublicOrigin  string
	PublicHTTPS   bool
	TrustedProxy  []netip.Prefix
	TrustCFHeader bool

	DBPath      string
	DBMaxSizeMB int64

	SessionSecret      []byte
	DataEncryptionKey  []byte
	DataEncryptionPrev []byte

	GoogleClientID     string
	GoogleClientSecret string

	AllowRegistration bool
	AdminEmails       map[string]struct{}

	MaxTasksPerUser    int
	MaxTitleLength     int
	MaxSessionsPerUser int
	MaxTotalUsers      int

	AllowCDNFonts     bool
	APIToken          []byte
	APITokenUserEmail string
}

func Load() (*Config, error) {
	cfg := &Config{
		ListenAddr:         envOr("APP_LISTEN_ADDR", ":8080"),
		BasePath:           normalizeBasePath(os.Getenv("APP_BASE_PATH")),
		PublicURL:          strings.TrimRight(strings.TrimSpace(os.Getenv("APP_PUBLIC_URL")), "/"),
		TrustCFHeader:      envBool("TRUST_CF_HEADER", false),
		DBPath:             envOr("DB_PATH", "/data/tasks.db"),
		DBMaxSizeMB:        envInt64("DB_MAX_SIZE_MB", 256),
		GoogleClientID:     strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_ID")),
		GoogleClientSecret: strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_SECRET")),
		AllowRegistration:  envBool("ALLOW_REGISTRATION", true),
		AdminEmails:        parseEmailSet(os.Getenv("ADMIN_EMAILS")),
		MaxTasksPerUser:    envInt("MAX_TASKS_PER_USER", 500),
		MaxTitleLength:     envInt("MAX_TITLE_LENGTH", 300),
		MaxSessionsPerUser: envInt("MAX_SESSIONS_PER_USER", 10),
		MaxTotalUsers:      envInt("MAX_TOTAL_USERS", 5000),
		AllowCDNFonts:      envBool("ALLOW_CDN_FONTS", true),
	}

	if cfg.PublicURL == "" {
		return nil, errors.New("APP_PUBLIC_URL is required")
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid APP_PUBLIC_URL: %q", cfg.PublicURL)
	}
	cfg.PublicOrigin = u.Scheme + "://" + u.Host
	cfg.PublicHTTPS = u.Scheme == "https"

	// Ensure APP_PUBLIC_URL path matches APP_BASE_PATH when configured.
	urlPath := normalizeBasePath(u.Path)
	if urlPath != cfg.BasePath {
		return nil, fmt.Errorf("APP_PUBLIC_URL path %q must match APP_BASE_PATH %q", urlPath, cfg.BasePath)
	}

	proxies, err := parseTrustedProxies(os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		return nil, err
	}
	cfg.TrustedProxy = proxies

	sessionSecret, err := decodeSecret(os.Getenv("SESSION_SECRET"), 32)
	if err != nil {
		return nil, fmt.Errorf("SESSION_SECRET: %w", err)
	}
	cfg.SessionSecret = sessionSecret

	encKey, err := decodeExactKey(os.Getenv("DATA_ENCRYPTION_KEY"), 32)
	if err != nil {
		return nil, fmt.Errorf("DATA_ENCRYPTION_KEY: %w", err)
	}
	cfg.DataEncryptionKey = encKey

	if len(cfg.SessionSecret) == len(cfg.DataEncryptionKey) &&
		subtle.ConstantTimeCompare(cfg.SessionSecret, cfg.DataEncryptionKey) == 1 {
		return nil, errors.New("DATA_ENCRYPTION_KEY must be distinct from SESSION_SECRET")
	}

	if prevRaw := strings.TrimSpace(os.Getenv("DATA_ENCRYPTION_KEY_OLD")); prevRaw != "" {
		prevKey, err := decodeExactKey(prevRaw, 32)
		if err != nil {
			return nil, fmt.Errorf("DATA_ENCRYPTION_KEY_OLD: %w", err)
		}
		cfg.DataEncryptionPrev = prevKey
	}

	if cfg.GoogleClientID == "" || cfg.GoogleClientSecret == "" {
		return nil, errors.New("GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are required")
	}
	if cfg.MaxTasksPerUser < 1 || cfg.MaxTasksPerUser > 50000 {
		return nil, errors.New("MAX_TASKS_PER_USER must be between 1 and 50000")
	}
	if cfg.MaxTitleLength < 10 || cfg.MaxTitleLength > 2000 {
		return nil, errors.New("MAX_TITLE_LENGTH must be between 10 and 2000")
	}
	if cfg.MaxSessionsPerUser < 1 || cfg.MaxSessionsPerUser > 100 {
		return nil, errors.New("MAX_SESSIONS_PER_USER must be between 1 and 100")
	}
	if cfg.MaxTotalUsers < 1 {
		return nil, errors.New("MAX_TOTAL_USERS must be >= 1")
	}
	if cfg.DBMaxSizeMB < 4 {
		return nil, errors.New("DB_MAX_SIZE_MB must be >= 4")
	}

	apiTokenRaw := strings.TrimSpace(os.Getenv("API_TOKEN"))
	apiTokenEmail := strings.ToLower(strings.TrimSpace(os.Getenv("API_TOKEN_USER_EMAIL")))
	if apiTokenRaw != "" {
		if len(apiTokenRaw) < 32 {
			return nil, errors.New("API_TOKEN must be at least 32 characters")
		}
		if rawSess := strings.TrimSpace(os.Getenv("SESSION_SECRET")); rawSess != "" &&
			subtle.ConstantTimeCompare([]byte(apiTokenRaw), []byte(rawSess)) == 1 {
			return nil, errors.New("API_TOKEN must be distinct from SESSION_SECRET")
		}
		if rawEnc := strings.TrimSpace(os.Getenv("DATA_ENCRYPTION_KEY")); rawEnc != "" &&
			subtle.ConstantTimeCompare([]byte(apiTokenRaw), []byte(rawEnc)) == 1 {
			return nil, errors.New("API_TOKEN must be distinct from DATA_ENCRYPTION_KEY")
		}
		if apiTokenEmail == "" {
			return nil, errors.New("API_TOKEN_USER_EMAIL is required when API_TOKEN is set")
		}
		cfg.APIToken = []byte(apiTokenRaw)
		cfg.APITokenUserEmail = apiTokenEmail
	}

	return cfg, nil
}

// LoadForKeyOp loads only DB and encryption keys for CLI maintenance commands (backup, rekey).
func LoadForKeyOp() (*Config, error) {
	cfg := &Config{
		DBPath:      envOr("DB_PATH", "/data/tasks.db"),
		DBMaxSizeMB: envInt64("DB_MAX_SIZE_MB", 256),
	}
	encKey, err := decodeExactKey(os.Getenv("DATA_ENCRYPTION_KEY"), 32)
	if err != nil {
		return nil, fmt.Errorf("DATA_ENCRYPTION_KEY: %w", err)
	}
	cfg.DataEncryptionKey = encKey
	if prevRaw := strings.TrimSpace(os.Getenv("DATA_ENCRYPTION_KEY_OLD")); prevRaw != "" {
		prevKey, err := decodeExactKey(prevRaw, 32)
		if err != nil {
			return nil, fmt.Errorf("DATA_ENCRYPTION_KEY_OLD: %w", err)
		}
		cfg.DataEncryptionPrev = prevKey
	}
	return cfg, nil
}

func (c *Config) OAuthRedirectURI() string {
	return c.PublicURL + "/auth/google/callback"
}

func (c *Config) SessionCookieName() string {
	if c.BasePath == "" && c.PublicHTTPS {
		return "__Host-tm_session"
	}
	return "tm_session"
}

func (c *Config) SessionCookiePath() string {
	if c.BasePath == "" {
		return "/"
	}
	return c.BasePath
}

func (c *Config) OAuthCookiePath() string {
	if c.BasePath == "" {
		return "/auth"
	}
	return c.BasePath + "/auth"
}

func (c *Config) IsAdminEmail(email string) bool {
	_, ok := c.AdminEmails[strings.ToLower(strings.TrimSpace(email))]
	return ok
}

func normalizeBasePath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "/" {
		return ""
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return strings.TrimRight(s, "/")
}

func parseTrustedProxies(raw string) ([]netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if strings.Contains(p, "/") {
			pfx, err := netip.ParsePrefix(p)
			if err != nil {
				return nil, fmt.Errorf("invalid TRUSTED_PROXIES CIDR %q: %w", p, err)
			}
			out = append(out, pfx)
			continue
		}
		addr, err := netip.ParseAddr(p)
		if err != nil {
			return nil, fmt.Errorf("invalid TRUSTED_PROXIES IP %q: %w", p, err)
		}
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		out = append(out, netip.PrefixFrom(addr.Unmap(), bits))
	}
	return out, nil
}

func parseEmailSet(raw string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		e := strings.ToLower(strings.TrimSpace(part))
		if e != "" {
			out[e] = struct{}{}
		}
	}
	return out
}

func decodeSecret(raw string, minBytes int) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("must be set")
	}
	if b, err := hex.DecodeString(raw); err == nil && len(b) >= minBytes {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(raw); err == nil && len(b) >= minBytes {
			return b, nil
		}
	}
	if len(raw) >= minBytes {
		return []byte(raw), nil
	}
	return nil, fmt.Errorf("must be at least %d bytes (hex or base64)", minBytes)
}

func decodeExactKey(raw string, exactBytes int) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("must be set")
	}
	if len(raw) == exactBytes*2 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == exactBytes {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(raw); err == nil && len(b) == exactBytes {
			return b, nil
		}
	}
	return nil, fmt.Errorf("must decode to exactly %d bytes (64 hex chars or base64)", exactBytes)
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func envInt64(key string, def int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def
	}
	return n
}

func envBool(key string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}
