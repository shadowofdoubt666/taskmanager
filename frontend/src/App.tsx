import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import {
  ApiError,
  clearCompletedTasks,
  clearCSRFToken,
  createTask,
  deleteAccount,
  deleteTask,
  fetchMe,
  fetchTasks,
  logout,
  logoutAll,
  updateTask,
  type TaskItem,
  type UserLimits,
  type UserProfile,
} from "./lib/api";
import { appUrl, currentRoute, navigateRoute, type AppRoute } from "./lib/basePath";
import { clearOfflineCache, loadSnapshot, saveSnapshot } from "./lib/offlineDb";
import { AccountMenu } from "./components/AccountMenu";
import { AuthScreen } from "./components/AuthScreen";
import { Header } from "./components/Header";
import { LegalPage } from "./components/LegalPage";
import { QuickAddBar } from "./components/QuickAddBar";
import { TaskRow } from "./components/TaskRow";
import { UndoToast } from "./components/UndoToast";

type AuthState = "loading" | "authenticated" | "unauthenticated";

type PendingUndo =
  | {
      type: "delete";
      task: TaskItem;
      index: number;
      timerId: number;
      message: string;
    }
  | {
      type: "clear_completed";
      tasks: TaskItem[];
      timerId: number;
      message: string;
    };

const DEFAULT_LIMITS: UserLimits = { maxTasks: 500, maxTitleLength: 300 };
const UNDO_WINDOW_MS = 5000;

export function App() {
  const [route, setRoute] = useState<AppRoute>(() => currentRoute());
  const [authState, setAuthState] = useState<AuthState>("loading");
  const [authError, setAuthError] = useState<string | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [limits, setLimits] = useState<UserLimits>(DEFAULT_LIMITS);
  const [tasks, setTasks] = useState<TaskItem[]>([]);
  const [isOffline, setIsOffline] = useState<boolean>(() => !navigator.onLine);
  const [completedOpen, setCompletedOpen] = useState(false);
  const [accountOpen, setAccountOpen] = useState(false);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [pendingUndo, setPendingUndo] = useState<PendingUndo | null>(null);

  const etagRef = useRef<string | null>(null);
  const userRef = useRef<UserProfile | null>(null);
  const limitsRef = useRef<UserLimits>(DEFAULT_LIMITS);
  const tasksRef = useRef<TaskItem[]>([]);
  const pendingUndoRef = useRef<PendingUndo | null>(null);
  const lastSyncAtRef = useRef<number>(0);
  const quickAddRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    userRef.current = user;
  }, [user]);

  useEffect(() => {
    limitsRef.current = limits;
  }, [limits]);

  useEffect(() => {
    tasksRef.current = tasks;
  }, [tasks]);

  useEffect(() => {
    pendingUndoRef.current = pendingUndo;
  }, [pendingUndo]);

  const persistSnapshot = useCallback((nextTasks: TaskItem[], nextEtag: string | null) => {
    const u = userRef.current;
    if (!u) return;
    void saveSnapshot({
      user: u,
      limits: limitsRef.current,
      tasks: nextTasks,
      etag: nextEtag,
      savedAt: Date.now(),
    });
  }, []);

  const handleUnauthorized = useCallback(() => {
    if (pendingUndoRef.current) {
      window.clearTimeout(pendingUndoRef.current.timerId);
      pendingUndoRef.current = null;
      setPendingUndo(null);
    }
    clearCSRFToken();
    etagRef.current = null;
    setUser(null);
    setTasks([]);
    setAccountOpen(false);
    setAuthState("unauthenticated");
    void clearOfflineCache();
  }, []);

  const showTransientError = useCallback((msg: string) => {
    setBannerError(msg);
  }, []);

  useEffect(() => {
    if (!bannerError) return;
    const t = window.setTimeout(() => setBannerError(null), 4000);
    return () => window.clearTimeout(t);
  }, [bannerError]);

  const commitPendingUndo = useCallback(
    async (keepalive: boolean) => {
      const pending = pendingUndoRef.current;
      if (!pending) return;

      window.clearTimeout(pending.timerId);
      pendingUndoRef.current = null;
      setPendingUndo(null);

      try {
        if (pending.type === "delete") {
          const res = await deleteTask(pending.task.id, keepalive);
          if (res.etag) etagRef.current = res.etag;
          persistSnapshot(tasksRef.current, etagRef.current);
        } else {
          const res = await clearCompletedTasks(keepalive);
          if (res.etag) etagRef.current = res.etag;
          persistSnapshot(tasksRef.current, etagRef.current);
        }
      } catch (err) {
        if (keepalive) return;
        if (err instanceof ApiError && err.status === 401) {
          handleUnauthorized();
          return;
        }
        // Restore tasks on network/server failure so nothing is silently lost.
        setTasks((prev) => {
          const restored =
            pending.type === "delete"
              ? [
                  ...prev.slice(0, Math.min(pending.index, prev.length)),
                  pending.task,
                  ...prev.slice(Math.min(pending.index, prev.length)),
                ]
              : [...prev, ...pending.tasks];
          persistSnapshot(restored, etagRef.current);
          return restored;
        });
        showTransientError(err instanceof Error ? err.message : "Could not delete task.");
      }
    },
    [handleUnauthorized, persistSnapshot, showTransientError],
  );

  const syncTasks = useCallback(
    async (force = false) => {
      if (authState !== "authenticated" || pendingUndoRef.current) return;
      const now = Date.now();
      if (!force && now - lastSyncAtRef.current < 1500) return;
      lastSyncAtRef.current = now;

      try {
        const res = await fetchTasks(force ? null : etagRef.current);
        setIsOffline(false);
        if (!res.notModified) {
          etagRef.current = res.etag;
          setTasks(res.tasks);
          persistSnapshot(res.tasks, res.etag);
        }
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          handleUnauthorized();
          return;
        }
        if (!navigator.onLine) {
          setIsOffline(true);
        }
      }
    },
    [authState, handleUnauthorized, persistSnapshot],
  );

  // Initial bootstrap + URL auth_error parsing + SW registration
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const errParam = params.get("auth_error");
    if (errParam) {
      setAuthError(errParam);
      params.delete("auth_error");
      const cleanSearch = params.toString();
      const nextUrl = window.location.pathname + (cleanSearch ? `?${cleanSearch}` : "");
      window.history.replaceState(null, "", nextUrl);
    }

    if ("serviceWorker" in navigator) {
      navigator.serviceWorker
        .register(appUrl("/sw.js"), { scope: appUrl("/") })
        .catch(() => undefined);
    }

    const onPopState = () => setRoute(currentRoute());
    window.addEventListener("popstate", onPopState);

    let cancelled = false;
    async function boot() {
      try {
        const me = await fetchMe();
        if (cancelled) return;
        setUser(me.user);
        setLimits(me.limits);
        setIsOffline(false);

        const taskRes = await fetchTasks(null);
        if (cancelled) return;
        if (!taskRes.notModified) {
          etagRef.current = taskRes.etag;
          setTasks(taskRes.tasks);
          void saveSnapshot({
            user: me.user,
            limits: me.limits,
            tasks: taskRes.tasks,
            etag: taskRes.etag,
            savedAt: Date.now(),
          });
        }
        setAuthState("authenticated");
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 401) {
          handleUnauthorized();
          return;
        }
        // Network failure: fall back to read-only IndexedDB snapshot if present.
        const snap = await loadSnapshot();
        if (cancelled) return;
        if (snap) {
          setUser(snap.user);
          setLimits(snap.limits);
          setTasks(snap.tasks);
          etagRef.current = snap.etag;
          setIsOffline(true);
          setAuthState("authenticated");
        } else {
          setIsOffline(!navigator.onLine);
          setAuthState("unauthenticated");
        }
      }
    }

    void boot();
    return () => {
      cancelled = true;
      window.removeEventListener("popstate", onPopState);
    };
  }, [handleUnauthorized]);

  // Silent ETag sync on visibility / focus / online + keepalive flush on pagehide
  useEffect(() => {
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        void syncTasks(false);
      }
    };
    const onFocus = () => {
      void syncTasks(false);
    };
    const onOnline = () => {
      setIsOffline(false);
      if (authState === "authenticated") {
        // Re-fetch /api/me first if we booted offline without a CSRF token.
        void fetchMe()
          .then((me) => {
            setUser(me.user);
            setLimits(me.limits);
            return syncTasks(true);
          })
          .catch((err) => {
            if (err instanceof ApiError && err.status === 401) {
              handleUnauthorized();
            }
          });
      }
    };
    const onOffline = () => setIsOffline(true);
    const onPageHide = () => {
      if (pendingUndoRef.current) {
        void commitPendingUndo(true);
      }
    };

    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("focus", onFocus);
    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);
    window.addEventListener("pagehide", onPageHide);
    return () => {
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("focus", onFocus);
      window.removeEventListener("online", onOnline);
      window.removeEventListener("offline", onOffline);
      window.removeEventListener("pagehide", onPageHide);
    };
  }, [authState, commitPendingUndo, handleUnauthorized, syncTasks]);

  // Global keyboard shortcuts: N focuses QuickAdd, Esc blurs QuickAdd
  useEffect(() => {
    if (authState !== "authenticated" || route !== "home") return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (accountOpen) return;
      const target = e.target as HTMLElement | null;
      const isEditable =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.isContentEditable);

      if (e.key === "Escape" && target === quickAddRef.current) {
        quickAddRef.current?.blur();
        return;
      }
      if (
        !isEditable &&
        !e.metaKey &&
        !e.ctrlKey &&
        !e.altKey &&
        (e.key === "n" || e.key === "N")
      ) {
        e.preventDefault();
        quickAddRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [accountOpen, authState, route]);

  const activeTasks = useMemo(() => tasks.filter((t) => !t.completed), [tasks]);
  const completedTasks = useMemo(() => tasks.filter((t) => t.completed), [tasks]);

  const handleAddTask = useCallback(
    async (title: string) => {
      if (pendingUndoRef.current) {
        await commitPendingUndo(false);
      }
      const tempId = `tmp-${Date.now()}-${Math.random().toString(16).slice(2)}`;
      const optimistic: TaskItem = { id: tempId, title, completed: false };

      setTasks((prev) => [optimistic, ...prev]);
      try {
        const res = await createTask(title);
        if (res.etag) etagRef.current = res.etag;
        setTasks((prev) => {
          const next = prev.map((t) => (t.id === tempId ? res.task : t));
          persistSnapshot(next, etagRef.current);
          return next;
        });
      } catch (err) {
        setTasks((prev) => prev.filter((t) => t.id !== tempId));
        if (err instanceof ApiError && err.status === 401) {
          handleUnauthorized();
          return;
        }
        showTransientError(err instanceof Error ? err.message : "Could not add task.");
        throw err;
      }
    },
    [commitPendingUndo, handleUnauthorized, persistSnapshot, showTransientError],
  );

  const handleToggleTask = useCallback(
    (task: TaskItem) => {
      if (task.id.startsWith("tmp-")) return;
      const nextCompleted = !task.completed;
      const snapshot = tasksRef.current;

      setTasks((prev) => {
        const without = prev.filter((t) => t.id !== task.id);
        const updated: TaskItem = { ...task, completed: nextCompleted };
        const active = without.filter((t) => !t.completed);
        const completed = without.filter((t) => t.completed);
        const next = nextCompleted
          ? [...active, updated, ...completed]
          : [updated, ...active, ...completed];
        persistSnapshot(next, etagRef.current);
        return next;
      });

      void updateTask(task.id, { completed: nextCompleted })
        .then((res) => {
          if (res.etag) etagRef.current = res.etag;
          persistSnapshot(tasksRef.current, etagRef.current);
        })
        .catch((err) => {
          if (err instanceof ApiError && err.status === 401) {
            handleUnauthorized();
            return;
          }
          setTasks(snapshot);
          persistSnapshot(snapshot, etagRef.current);
          showTransientError(err instanceof Error ? err.message : "Could not update task.");
        });
    },
    [handleUnauthorized, persistSnapshot, showTransientError],
  );

  const handleRenameTask = useCallback(
    async (task: TaskItem, nextTitle: string) => {
      if (task.id.startsWith("tmp-")) return;
      const snapshot = tasksRef.current;

      setTasks((prev) => {
        const next = prev.map((t) => (t.id === task.id ? { ...t, title: nextTitle } : t));
        persistSnapshot(next, etagRef.current);
        return next;
      });

      try {
        const res = await updateTask(task.id, { title: nextTitle });
        if (res.etag) etagRef.current = res.etag;
        setTasks((prev) => {
          const next = prev.map((t) => (t.id === task.id ? res.task : t));
          persistSnapshot(next, etagRef.current);
          return next;
        });
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          handleUnauthorized();
          return;
        }
        setTasks(snapshot);
        persistSnapshot(snapshot, etagRef.current);
        showTransientError(err instanceof Error ? err.message : "Could not rename task.");
        throw err;
      }
    },
    [handleUnauthorized, persistSnapshot, showTransientError],
  );

  const handleDeleteTask = useCallback(
    (task: TaskItem) => {
      if (task.id.startsWith("tmp-")) return;
      if (pendingUndoRef.current) {
        void commitPendingUndo(false);
      }

      const idx = tasksRef.current.findIndex((t) => t.id === task.id);
      if (idx === -1) return;

      setTasks((prev) => {
        const next = prev.filter((t) => t.id !== task.id);
        persistSnapshot(next, etagRef.current);
        return next;
      });

      const timerId = window.setTimeout(() => {
        void commitPendingUndo(false);
      }, UNDO_WINDOW_MS);

      setPendingUndo({
        type: "delete",
        task,
        index: idx,
        timerId,
        message: "Task deleted",
      });
    },
    [commitPendingUndo, persistSnapshot],
  );

  const handleClearCompleted = useCallback(() => {
    const doneList = tasksRef.current.filter((t) => t.completed);
    if (doneList.length === 0) return;

    if (pendingUndoRef.current) {
      void commitPendingUndo(false);
    }

    setTasks((prev) => {
      const next = prev.filter((t) => !t.completed);
      persistSnapshot(next, etagRef.current);
      return next;
    });
    setCompletedOpen(false);

    const timerId = window.setTimeout(() => {
      void commitPendingUndo(false);
    }, UNDO_WINDOW_MS);

    const label =
      doneList.length === 1
        ? "Cleared 1 completed task"
        : `Cleared ${doneList.length} completed tasks`;

    setPendingUndo({
      type: "clear_completed",
      tasks: doneList,
      timerId,
      message: label,
    });
  }, [commitPendingUndo, persistSnapshot]);

  const handleUndo = useCallback(() => {
    const pending = pendingUndoRef.current;
    if (!pending) return;

    window.clearTimeout(pending.timerId);
    pendingUndoRef.current = null;
    setPendingUndo(null);

    setTasks((prev) => {
      const restored =
        pending.type === "delete"
          ? [
              ...prev.slice(0, Math.min(pending.index, prev.length)),
              pending.task,
              ...prev.slice(Math.min(pending.index, prev.length)),
            ]
          : [...prev, ...pending.tasks];
      persistSnapshot(restored, etagRef.current);
      return restored;
    });
  }, [persistSnapshot]);

  const handleSignOut = useCallback(async () => {
    if (pendingUndoRef.current) {
      await commitPendingUndo(false);
    }
    if (!isOffline) {
      await logout();
    }
    handleUnauthorized();
  }, [commitPendingUndo, handleUnauthorized, isOffline]);

  const handleSignOutAll = useCallback(async () => {
    if (pendingUndoRef.current) {
      await commitPendingUndo(false);
    }
    await logoutAll();
    handleUnauthorized();
  }, [commitPendingUndo, handleUnauthorized]);

  const handleDeleteAccount = useCallback(async () => {
    if (pendingUndoRef.current) {
      window.clearTimeout(pendingUndoRef.current.timerId);
      pendingUndoRef.current = null;
      setPendingUndo(null);
    }
    await deleteAccount();
    handleUnauthorized();
  }, [handleUnauthorized]);

  const goLegal = useCallback((page: "privacy" | "terms") => {
    navigateRoute(page);
    setRoute(page);
  }, []);

  const goHome = useCallback(() => {
    navigateRoute("home");
    setRoute("home");
  }, []);

  if (route === "privacy" || route === "terms") {
    return <LegalPage page={route} onBack={goHome} />;
  }

  if (authState === "loading") {
    return (
      <div className="liquid-canvas flex min-h-dvh items-center justify-center px-5">
        <div className="h-7 w-7 animate-spin rounded-full border-2 border-accent border-t-transparent" />
      </div>
    );
  }

  if (authState === "unauthenticated" || !user) {
    return <AuthScreen authError={authError} onNavigateLegal={goLegal} />;
  }

  const atQuota = tasks.length >= limits.maxTasks;

  return (
    <div className="liquid-canvas min-h-dvh px-5 py-5 safe-top safe-bottom">
      <div className="mx-auto w-full max-w-xl pb-20">
        <Header
          user={user}
          openCount={activeTasks.length}
          isOffline={isOffline}
          onOpenAccount={() => setAccountOpen(true)}
        />

        {bannerError && (
          <div
            role="alert"
            className="mb-4 rounded-2xl bg-danger-soft px-4 py-2.5 text-[13px] font-medium text-danger"
          >
            {bannerError}
          </div>
        )}

        <QuickAddBar
          ref={quickAddRef}
          disabled={isOffline}
          atQuota={atQuota}
          maxLength={limits.maxTitleLength}
          onAdd={handleAddTask}
        />

        <main>
          <section aria-label="Open tasks" className="glass-surface overflow-hidden rounded-[24px]">
            {activeTasks.length === 0 ? (
              <div className="px-6 py-12 text-center">
                <p className="text-[15px] font-medium text-secondary">All clear.</p>
              </div>
            ) : (
              <ul className="m-0 list-none p-1">
                {activeTasks.map((task, idx) => (
                  <TaskRow
                    key={task.id}
                    task={task}
                    disabled={isOffline}
                    maxLength={limits.maxTitleLength}
                    isFirst={idx === 0}
                    onToggle={handleToggleTask}
                    onRename={handleRenameTask}
                    onDelete={handleDeleteTask}
                  />
                ))}
              </ul>
            )}
          </section>

          {completedTasks.length > 0 && (
            <section
              aria-label="Completed tasks"
              className="glass-surface mt-4 overflow-hidden rounded-[24px]"
            >
              <div className="flex items-center justify-between gap-2 px-4 py-3">
                <button
                  type="button"
                  onClick={() => setCompletedOpen((v) => !v)}
                  aria-expanded={completedOpen}
                  className="flex flex-1 cursor-pointer items-center gap-2 text-left text-[14px] font-semibold text-secondary hover:text-primary"
                >
                  {completedOpen ? (
                    <ChevronDown className="h-4 w-4 text-tertiary" />
                  ) : (
                    <ChevronRight className="h-4 w-4 text-tertiary" />
                  )}
                  <span>Completed</span>
                  <span className="tnum rounded-full bg-accent-soft px-2 py-0.5 text-[12px] font-semibold text-accent">
                    {completedTasks.length}
                  </span>
                </button>

                <button
                  type="button"
                  disabled={isOffline}
                  onClick={handleClearCompleted}
                  className="cursor-pointer rounded-full px-2.5 py-1 text-[12px] font-medium text-tertiary transition-colors hover:text-danger disabled:pointer-events-none disabled:opacity-40"
                >
                  Clear completed
                </button>
              </div>

              {completedOpen && (
                <ul className="m-0 list-none border-t glass-divider p-1">
                  {completedTasks.map((task, idx) => (
                    <TaskRow
                      key={task.id}
                      task={task}
                      disabled={isOffline}
                      maxLength={limits.maxTitleLength}
                      isFirst={idx === 0}
                      onToggle={handleToggleTask}
                      onRename={handleRenameTask}
                      onDelete={handleDeleteTask}
                    />
                  ))}
                </ul>
              )}
            </section>
          )}
        </main>
      </div>

      {accountOpen && (
        <AccountMenu
          user={user}
          taskCount={tasks.length}
          limits={limits}
          isOffline={isOffline}
          onSignOut={handleSignOut}
          onSignOutAll={handleSignOutAll}
          onDeleteAccount={handleDeleteAccount}
          onNavigateLegal={goLegal}
          onClose={() => setAccountOpen(false)}
        />
      )}

      {pendingUndo && <UndoToast message={pendingUndo.message} onUndo={handleUndo} />}
    </div>
  );
}
