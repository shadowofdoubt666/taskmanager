# TaskManager

Minimalist self-hosted task manager PWA with adaptive Light/Dark UI, OIDC+PKCE login (`openid email profile` only), AES-256-GCM at-rest task title encryption, ETag focus sync, and offline IndexedDB read-only cache.

## Stack & Structure
- `backend/`: Go 1.24 static binary, embedded SPA, SQLite WAL (`modernc.org/sqlite`).
- `frontend/`: React 19, TypeScript, Vite 6, Tailwind CSS v4, `lucide-react`.
- `Dockerfile`, `docker-compose.yml`, `Caddyfile.example`, `.env.example`.

## Hard Invariants
- **Public repo:** never commit IPs, domains, emails, encryption keys, `.env`, or `.specs/` drafts.
- **UI typography:** use Apple SF Pro system stack with `font-variant-numeric: tabular-nums` for numbers/counters (no monospace or `Inter`).
- **Encryption:** never break AES-256-GCM AAD binding (`user_id:task_id`) or `rekey` migration compatibility.
- **Subpath & CSP isolation:** preserve distinct cookie paths (`tm_session`, `tm_oauth_state`), SW scope, IndexedDB name, strict CSP, and triple-layer CSRF checks.
- **Rate limits & sync:** keep `ETag`/`If-None-Match` sync, offline cache wipe on logout/`401`, and undo `keepalive` commit semantics intact.

## Verification
- Backend: `cd backend && go test ./...`
- Frontend: `cd frontend && npm run typecheck && npm run build`
- Full container check: `docker build .`
