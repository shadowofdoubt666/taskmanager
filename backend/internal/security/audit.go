package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
)

// AuditLogger emits structured JSON security events without logging PII,
// email addresses, session tokens, cookies, or task contents.
type AuditLogger struct {
	logger *slog.Logger
	salt   []byte
}

func NewAuditLogger(logger *slog.Logger, salt []byte) *AuditLogger {
	return &AuditLogger{
		logger: logger,
		salt:   salt,
	}
}

func (a *AuditLogger) HashTag(value string) string {
	if value == "" {
		return ""
	}
	mac := hmac.New(sha256.New, a.salt)
	mac.Write([]byte("tm-audit-v1:"))
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

func (a *AuditLogger) Event(event string, status int, clientIP, userID, detail string) {
	if a == nil || a.logger == nil {
		return
	}
	attrs := []any{
		slog.String("audit_event", event),
		slog.Int("status", status),
	}
	if clientIP != "" {
		attrs = append(attrs, slog.String("ip_hash", a.HashTag(clientIP)))
	}
	if userID != "" {
		attrs = append(attrs, slog.String("user_id", userID))
	}
	if detail != "" {
		attrs = append(attrs, slog.String("detail", detail))
	}
	a.logger.Info("security_audit", attrs...)
}
