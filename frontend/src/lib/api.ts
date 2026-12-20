import { appUrl } from "./basePath";

export interface UserProfile {
  id: string;
  email: string;
  displayName: string;
}

export interface UserLimits {
  maxTasks: number;
  maxTitleLength: number;
}

export interface MeResponse {
  user: UserProfile;
  csrfToken: string;
  limits: UserLimits;
}

export interface TaskItem {
  id: string;
  title: string;
  completed: boolean;
}

export type TasksFetchResult =
  | { notModified: true }
  | { notModified: false; etag: string | null; version: number; tasks: TaskItem[] };

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

let csrfToken = "";

export function setCSRFToken(token: string): void {
  csrfToken = token;
}

export function clearCSRFToken(): void {
  csrfToken = "";
}

async function parseError(res: Response): Promise<ApiError> {
  try {
    const body = (await res.json()) as { error?: string };
    if (body && typeof body.error === "string" && body.error.trim()) {
      return new ApiError(res.status, body.error);
    }
  } catch {
    // Ignore non-JSON error bodies
  }
  return new ApiError(res.status, `Request failed (${res.status})`);
}

async function request(
  path: string,
  options: {
    method?: string;
    body?: unknown;
    headers?: Record<string, string>;
    keepalive?: boolean;
  } = {},
): Promise<Response> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {
    ...(options.headers ?? {}),
  };

  if (method !== "GET" && method !== "HEAD" && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }

  let bodyStr: string | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    bodyStr = JSON.stringify(options.body);
  }

  return fetch(appUrl(path), {
    method,
    credentials: "same-origin",
    cache: "no-store",
    headers,
    body: bodyStr,
    keepalive: options.keepalive,
  });
}

export async function fetchMe(): Promise<MeResponse> {
  const res = await request("/api/me");
  if (!res.ok) {
    throw await parseError(res);
  }
  const data = (await res.json()) as MeResponse;
  setCSRFToken(data.csrfToken);
  return data;
}

export async function fetchTasks(ifNoneMatch?: string | null): Promise<TasksFetchResult> {
  const headers: Record<string, string> = {};
  if (ifNoneMatch) {
    headers["If-None-Match"] = ifNoneMatch;
  }
  const res = await request("/api/tasks", { headers });
  if (res.status === 304) {
    return { notModified: true };
  }
  if (!res.ok) {
    throw await parseError(res);
  }
  const data = (await res.json()) as { version: number; tasks: TaskItem[] };
  return {
    notModified: false,
    etag: res.headers.get("ETag"),
    version: data.version,
    tasks: Array.isArray(data.tasks) ? data.tasks : [],
  };
}

export async function createTask(title: string): Promise<{ task: TaskItem; etag: string | null; version: number }> {
  const res = await request("/api/tasks", {
    method: "POST",
    body: { title },
  });
  if (!res.ok) {
    throw await parseError(res);
  }
  const data = (await res.json()) as { version: number; task: TaskItem };
  return {
    task: data.task,
    etag: res.headers.get("ETag"),
    version: data.version,
  };
}

export async function updateTask(
  id: string,
  patch: { title?: string; completed?: boolean },
): Promise<{ task: TaskItem; etag: string | null; version: number }> {
  const res = await request(`/api/tasks/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: patch,
  });
  if (!res.ok) {
    throw await parseError(res);
  }
  const data = (await res.json()) as { version: number; task: TaskItem };
  return {
    task: data.task,
    etag: res.headers.get("ETag"),
    version: data.version,
  };
}

export async function deleteTask(id: string, keepalive = false): Promise<{ etag: string | null; version: number }> {
  const res = await request(`/api/tasks/${encodeURIComponent(id)}`, {
    method: "DELETE",
    keepalive,
  });
  if (!res.ok) {
    throw await parseError(res);
  }
  const data = (await res.json()) as { version: number };
  return {
    etag: res.headers.get("ETag"),
    version: data.version,
  };
}

export async function clearCompletedTasks(keepalive = false): Promise<{ etag: string | null; version: number; deletedCount: number }> {
  const res = await request("/api/tasks/completed", {
    method: "DELETE",
    keepalive,
  });
  if (!res.ok) {
    throw await parseError(res);
  }
  const data = (await res.json()) as { version: number; deletedCount: number };
  return {
    etag: res.headers.get("ETag"),
    version: data.version,
    deletedCount: data.deletedCount,
  };
}

export async function logout(): Promise<void> {
  const res = await request("/auth/logout", { method: "POST" });
  if (!res.ok && res.status !== 401) {
    throw await parseError(res);
  }
  clearCSRFToken();
}

export async function logoutAll(): Promise<void> {
  const res = await request("/auth/logout-all", { method: "POST" });
  if (!res.ok && res.status !== 401) {
    throw await parseError(res);
  }
  clearCSRFToken();
}

export async function deleteAccount(): Promise<void> {
  const res = await request("/api/account", { method: "DELETE" });
  if (!res.ok) {
    throw await parseError(res);
  }
  clearCSRFToken();
}
