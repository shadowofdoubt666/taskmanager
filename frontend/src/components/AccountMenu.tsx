import { useEffect, useState } from "react";
import { LogOut, Trash2 } from "lucide-react";
import type { UserLimits, UserProfile } from "../lib/api";

interface AccountMenuProps {
  user: UserProfile;
  taskCount: number;
  limits: UserLimits;
  isOffline: boolean;
  onSignOut: () => Promise<void>;
  onSignOutAll: () => Promise<void>;
  onDeleteAccount: () => Promise<void>;
  onNavigateLegal: (page: "privacy" | "terms") => void;
  onClose: () => void;
}

export function AccountMenu({
  user,
  taskCount,
  limits,
  isOffline,
  onSignOut,
  onSignOutAll,
  onDeleteAccount,
  onNavigateLegal,
  onClose,
}: AccountMenuProps) {
  const [busy, setBusy] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy, onClose]);

  async function runAction(fn: () => Promise<void>) {
    setBusy(true);
    setErr(null);
    try {
      await fn();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Action failed.");
      setBusy(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-40"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div className="mx-auto flex w-full max-w-xl justify-end px-5 pt-20">
        <div
          role="dialog"
          aria-label="Account menu"
          className="glass-elevated animate-sheet-in w-full max-w-[290px] rounded-[24px] p-4"
        >
          <div className="pb-3">
            {user.displayName && (
              <p className="truncate text-[15px] font-semibold text-primary">{user.displayName}</p>
            )}
            <p className="truncate text-[13px] text-secondary">{user.email}</p>
            <p className="tnum mt-1.5 text-[12px] text-tertiary">
              {taskCount} / {limits.maxTasks} tasks
            </p>
          </div>

          <div className="space-y-1.5 border-t glass-divider pt-3">
            <button
              type="button"
              disabled={busy}
              onClick={() => void runAction(onSignOut)}
              className="task-row flex min-h-[42px] w-full cursor-pointer items-center gap-2.5 rounded-xl px-3 text-[14px] font-medium text-primary disabled:opacity-45"
            >
              <LogOut className="h-4 w-4 text-secondary" />
              <span>Sign out</span>
            </button>

            <button
              type="button"
              disabled={busy || isOffline}
              onClick={() => void runAction(onSignOutAll)}
              className="task-row flex min-h-[42px] w-full cursor-pointer items-center gap-2.5 rounded-xl px-3 text-[14px] font-medium text-secondary disabled:opacity-45"
            >
              <LogOut className="h-4 w-4 text-tertiary" />
              <span>Sign out all devices</span>
            </button>

            <button
              type="button"
              disabled={busy || isOffline}
              onClick={() => {
                if (!confirmDelete) {
                  setConfirmDelete(true);
                  return;
                }
                void runAction(onDeleteAccount);
              }}
              className={`flex min-h-[42px] w-full cursor-pointer items-center gap-2.5 rounded-xl px-3 text-[14px] font-semibold disabled:opacity-45 ${
                confirmDelete ? "bg-danger-soft text-danger" : "task-row text-danger"
              }`}
            >
              <Trash2 className="h-4 w-4" />
              <span>{confirmDelete ? "Confirm permanent delete" : "Delete account"}</span>
            </button>
          </div>

          {err && <p className="mt-2 text-[12px] text-danger">{err}</p>}

          <div className="mt-3 flex items-center justify-center gap-3 border-t glass-divider pt-2.5 text-[12px] text-tertiary">
            <button
              type="button"
              onClick={() => {
                onClose();
                onNavigateLegal("privacy");
              }}
              className="cursor-pointer py-1 hover:text-primary"
            >
              Privacy
            </button>
            <span aria-hidden="true">·</span>
            <button
              type="button"
              onClick={() => {
                onClose();
                onNavigateLegal("terms");
              }}
              className="cursor-pointer py-1 hover:text-primary"
            >
              Terms
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
