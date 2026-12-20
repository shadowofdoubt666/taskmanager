let cachedBase: string | null = null;

export function getBasePath(): string {
  if (cachedBase !== null) {
    return cachedBase;
  }
  const meta = document.querySelector<HTMLMetaElement>('meta[name="app-base-path"]');
  const raw = (meta?.content ?? "").trim();
  if (!raw || raw === "/" || raw === "__BASE_PATH__") {
    cachedBase = "";
    return "";
  }
  const withSlash = raw.startsWith("/") ? raw : `/${raw}`;
  cachedBase = withSlash.replace(/\/+$/, "");
  return cachedBase;
}

export function appUrl(relPath: string): string {
  const base = getBasePath();
  const normalized = relPath.startsWith("/") ? relPath : `/${relPath}`;
  if (!base) {
    return normalized;
  }
  return `${base}${normalized}`;
}

export type AppRoute = "home" | "privacy" | "terms";

export function currentRoute(): AppRoute {
  const base = getBasePath();
  let p = window.location.pathname;
  if (base && p.startsWith(base)) {
    p = p.slice(base.length) || "/";
  }
  p = p.replace(/\/+$/, "") || "/";
  if (p === "/privacy") return "privacy";
  if (p === "/terms") return "terms";
  return "home";
}

export function navigateRoute(route: AppRoute): void {
  const target = route === "home" ? appUrl("/") : appUrl(`/${route}`);
  if (window.location.pathname !== target) {
    window.history.pushState(null, "", target);
  }
}
