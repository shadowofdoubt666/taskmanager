const BASE_PATH = "__BASE_PATH__";
const CACHE_NAME = "taskmanager-shell-__CACHE_VER__";
const APP_ROOT = BASE_PATH ? `${BASE_PATH}/` : "/";

const PRECACHE_URLS = [
  APP_ROOT,
  `${BASE_PATH}/manifest.webmanifest`,
  `${BASE_PATH}/icons/favicon.svg`,
  `${BASE_PATH}/icons/icon-192.png`,
  `${BASE_PATH}/icons/icon-512.png`,
  `${BASE_PATH}/icons/apple-touch-icon.png`,
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(PRECACHE_URLS).catch(() => undefined))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k.startsWith("taskmanager-shell-") && k !== CACHE_NAME)
            .map((k) => caches.delete(k)),
        ),
      )
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  const url = new URL(req.url);

  // Cache SF Pro Web fonts from jsDelivr for crisp offline typography on non-Apple devices.
  if (url.origin === "https://cdn.jsdelivr.net" && url.pathname.includes("/sf-font@")) {
    event.respondWith(
      caches.open(CACHE_NAME).then((cache) =>
        cache.match(req).then((hit) => {
          if (hit) return hit;
          return fetch(req).then((res) => {
            if (res.ok) cache.put(req, res.clone());
            return res;
          });
        }),
      ),
    );
    return;
  }

  if (url.origin !== self.location.origin) return;

  // Strictly stay within our own subpath scope so sibling apps on the same origin are untouched.
  if (BASE_PATH && url.pathname !== BASE_PATH && !url.pathname.startsWith(`${BASE_PATH}/`)) {
    return;
  }

  const relPath = BASE_PATH ? url.pathname.slice(BASE_PATH.length) || "/" : url.pathname;

  // Never intercept or HTTP-cache API, auth, or health endpoints.
  if (relPath.startsWith("/api/") || relPath.startsWith("/auth/") || relPath === "/healthz") {
    return;
  }

  // Navigation requests: network-first, fall back to cached app shell when offline.
  if (req.mode === "navigate") {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res.ok) {
            const copy = res.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(APP_ROOT, copy));
          }
          return res;
        })
        .catch(() => caches.match(APP_ROOT)),
    );
    return;
  }

  // Static hashed assets & icons: cache-first.
  if (relPath.startsWith("/assets/") || relPath.startsWith("/icons/")) {
    event.respondWith(
      caches.open(CACHE_NAME).then((cache) =>
        cache.match(req).then((hit) => {
          if (hit) return hit;
          return fetch(req).then((res) => {
            if (res.ok) cache.put(req, res.clone());
            return res;
          });
        }),
      ),
    );
  }
});
