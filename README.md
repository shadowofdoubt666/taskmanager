# TaskManager

A minimalist, security-hardened, self-hosted task manager PWA designed in Apple's Liquid Glass aesthetic — built for people tired of bloated project management suites and tired of typing "done" in plain notes.

## Features

- **Strict Minimalism:** Add a task, check it off, uncheck it, edit inline, or delete it. No boards, no projects, no tags, no due dates, no reminders, no clutter.
- **Instant Capture & Undo:** Always-ready quick-add bar (`N` hotkey, `Enter` keeps focus), collapsible `Completed` section with `Clear completed`, and a 5-second `Undo` toast on deletions.
- **Google Sign-In Only (Never Syncs with Google Tasks):** OpenID Connect + PKCE (`S256`) using strictly `openid email profile` scopes.
- **AES-256-GCM Encryption at Rest:** Every task title is encrypted in SQLite using AES-256-GCM with a fresh random 96-bit nonce and AAD cryptographically bound to `(user_id, task_id)`, plus built-in `rekey` support for key rotation.
- **Silent Multi-Device Sync:** Conditional `If-None-Match` (`ETag`) sync on tab focus/visibility (`304 Not Modified` without decrypting rows when unchanged).
- **Installable PWA with Offline Viewing:** Caches the app shell and a per-user IndexedDB read-only snapshot when offline (immediately wiped on sign-out, session revocation, account deletion, or `401`).
- **Adaptive Apple Liquid Glass UI:** Automatic Light & Dark mode following system preference with Apple SF Pro typography (`tabular-nums`).
- **Defense-in-Depth Web Security:**
  - Strict `Content-Security-Policy` (`default-src 'none'`, no `unsafe-inline`, `img-src 'self' data:`), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `COOP`, `CORP`, `Permissions-Policy`, `HSTS`.
  - Subpath-isolated session cookies (`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=<basePath>` or `__Host-` at root), SHA-256 hashed session storage, plus triple-layer CSRF protection (`SameSite=Lax` + `Origin`/`Referer`/`Sec-Fetch-Site` + session-bound `X-CSRF-Token`).
  - Bounded-memory LRU per-IP and per-user rate limiters, global concurrency cap, strict `MaxBytesReader` & `DisallowUnknownFields` JSON parsing, control/bidi character filtering, per-user quotas, `ALLOW_REGISTRATION=false` kill-switch, and privacy-preserving JSON audit logs.
  - Distroless non-root read-only container (`uid=65532`, single Go external dependency: `modernc.org/sqlite`).

## Architecture

- **Backend:** Go 1.24 (`net/http`, `crypto/aes`, `crypto/cipher`, `log/slog`), pure-Go SQLite (`modernc.org/sqlite` WAL mode), embedded static SPA via `//go:embed`.
- **Frontend:** React 19, Vite, TypeScript, Tailwind CSS v4.
- **Deployment:** Single multi-stage Docker image (`gcr.io/distroless/static-debian12:nonroot`). Supports both root domain (`APP_BASE_PATH=`) and subpath mounting (`APP_BASE_PATH=/taskmanager`).

## Quick Start (Self-Hosting)

### 1. Create Google OAuth 2.0 Credentials

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create a project (e.g. `TaskManager`).
2. Under **Google Auth Platform → Branding / Audience**:
   - Select **External** user type and set Publishing status to **In production**.
   - Add your domain to **Authorized domains**.
   - Set **Home page**, **Privacy policy** (`<APP_PUBLIC_URL>/privacy`), and **Terms of service** (`<APP_PUBLIC_URL>/terms`).
   - Add only non-sensitive scopes: `openid`, `email`, `profile`.
3. Under **Clients → Create Client → Web application**:
   - **Authorized JavaScript origins:** `https://your-domain.com`
   - **Authorized redirect URIs:** `<APP_PUBLIC_URL>/auth/google/callback`

### 2. Configure Environment

```bash
cp .env.example .env
```

Generate two distinct 32-byte secrets:

```bash
# Session signing secret
openssl rand -hex 32

# AES-256-GCM at-rest encryption key for task titles
openssl rand -hex 32
```

Set `APP_PUBLIC_URL`, `APP_BASE_PATH`, `SESSION_SECRET`, `DATA_ENCRYPTION_KEY`, `GOOGLE_CLIENT_ID`, and `GOOGLE_CLIENT_SECRET` in `.env`.

### 3. Prepare Data Directory & Run

```bash
mkdir -p data
sudo chown 65532:65532 data
docker compose up -d --build
```

Put a TLS reverse proxy (see `Caddyfile.example`) in front of `127.0.0.1:8080` and configure `TRUSTED_PROXIES` with your proxy's IP/CIDR.

## CLI Subcommands

- `taskmanager` (or `taskmanager serve`): Run the HTTP server.
- `taskmanager healthcheck`: Check `/healthz` locally (used by Docker `HEALTHCHECK`).
- `taskmanager backup /data/backup.db`: Perform a consistent online SQLite backup via `VACUUM INTO`.
- `taskmanager rekey`: Re-encrypt all task titles from `DATA_ENCRYPTION_KEY_OLD` to `DATA_ENCRYPTION_KEY`.

## License

[MIT](LICENSE)
