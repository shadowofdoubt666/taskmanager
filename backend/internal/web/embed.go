package web

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var distFS embed.FS

type Handler struct {
	basePath     string
	indexHTML    []byte
	manifestJSON []byte
	swJS         []byte
	staticFS     http.Handler
	hasIndex     bool
}

func NewHandler(basePath string) *Handler {
	sub, _ := fs.Sub(distFS, "dist")

	h := &Handler{
		basePath: basePath,
		staticFS: http.FileServer(http.FS(sub)),
	}

	cacheVer := "v1"
	if rawIndex, err := fs.ReadFile(sub, "index.html"); err == nil && len(rawIndex) > 0 {
		sum := sha256.Sum256(rawIndex)
		cacheVer = hex.EncodeToString(sum[:6])

		rendered := string(rawIndex)
		rendered = strings.ReplaceAll(rendered, "__BASE_PATH__", basePath)
		rendered = strings.ReplaceAll(rendered, `"./assets/`, `"`+basePath+`/assets/`)
		rendered = strings.ReplaceAll(rendered, `"./icons/`, `"`+basePath+`/icons/`)
		rendered = strings.ReplaceAll(rendered, `"./manifest.webmanifest"`, `"`+basePath+`/manifest.webmanifest"`)
		h.indexHTML = []byte(rendered)
		h.hasIndex = true
	}

	if rawManifest, err := fs.ReadFile(sub, "manifest.webmanifest"); err == nil && len(rawManifest) > 0 {
		rendered := strings.ReplaceAll(string(rawManifest), "__BASE_PATH__", basePath)
		h.manifestJSON = []byte(rendered)
	}

	if rawSW, err := fs.ReadFile(sub, "sw.js"); err == nil && len(rawSW) > 0 {
		rendered := strings.ReplaceAll(string(rawSW), "__BASE_PATH__", basePath)
		rendered = strings.ReplaceAll(rendered, "__CACHE_VER__", cacheVer)
		h.swJS = []byte(rendered)
	}

	return h
}

func (h *Handler) ServeManifest(w http.ResponseWriter, r *http.Request) {
	if len(h.manifestJSON) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(h.manifestJSON)
}

func (h *Handler) ServeSW(w http.ResponseWriter, r *http.Request) {
	if len(h.swJS) == 0 {
		http.NotFound(w, r)
		return
	}
	scope := h.basePath + "/"
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("Service-Worker-Allowed", scope)
	_, _ = w.Write(h.swJS)
}

func (h *Handler) ServeSPA(w http.ResponseWriter, r *http.Request) {
	clean := path.Clean("/" + r.URL.Path)

	if strings.HasPrefix(clean, "/assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		h.staticFS.ServeHTTP(w, r)
		return
	}
	if strings.HasPrefix(clean, "/icons/") || clean == "/favicon.ico" {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		h.staticFS.ServeHTTP(w, r)
		return
	}

	// Strictly allow known SPA routes only; reject arbitrary deep paths with 404.
	switch clean {
	case "/", "/index.html", "/privacy", "/terms":
		if !h.hasIndex {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("TaskManager backend running (frontend bundle not embedded)"))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(h.indexHTML)
	default:
		http.NotFound(w, r)
	}
}
