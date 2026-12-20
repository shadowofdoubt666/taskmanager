# syntax=docker/dockerfile:1.7

# Stage 1: Build minimalist Apple Liquid Glass React PWA
FROM node:22-alpine AS frontend-builder
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci --no-audit --no-fund || npm install --no-audit --no-fund
COPY frontend/ ./
RUN npm run typecheck && npm run build

# Stage 2: Build static Go server with embedded frontend assets
FROM golang:1.24-alpine AS backend-builder
WORKDIR /src/backend
COPY backend/go.mod backend/go.sum* ./
RUN go mod download
COPY backend/ ./
COPY --from=frontend-builder /src/frontend/dist ./internal/web/dist
RUN CGO_ENABLED=0 GOOS=linux go test -count=1 ./...
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/taskmanager ./cmd/taskmanager

# Stage 3: Minimal distroless runtime image (no shell, non-root uid 65532)
FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /
COPY --from=backend-builder /out/taskmanager /taskmanager
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/taskmanager"]
