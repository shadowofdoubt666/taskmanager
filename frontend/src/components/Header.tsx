import { WifiOff } from "lucide-react";
import type { UserProfile } from "../lib/api";

interface HeaderProps {
  user: UserProfile;
  openCount: number;
  isOffline: boolean;
  onOpenAccount: () => void;
}

function getInitials(user: UserProfile): string {
  const src = (user.displayName || user.email || "?").trim();
  const parts = src.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }
  return src.slice(0, 2).toUpperCase();
}

export function Header({ user, openCount, isOffline, onOpenAccount }: HeaderProps) {
  const initials = getInitials(user);

  return (
    <header className="flex items-center justify-between gap-3 pt-2 pb-5">
      <div className="flex items-baseline gap-2.5">
        <h1 className="text-[30px] font-semibold tracking-tight text-primary">Tasks</h1>
        {openCount > 0 && (
          <span className="tnum text-[14px] font-medium text-tertiary">
            {openCount} open
          </span>
        )}
      </div>

      <div className="flex items-center gap-2.5">
        {isOffline && (
          <span
            role="status"
            className="glass-surface inline-flex items-center gap-1.5 rounded-full px-3 py-1.5 text-[12px] font-medium text-secondary"
          >
            <WifiOff className="h-3.5 w-3.5 text-tertiary" />
            <span>Offline</span>
          </span>
        )}

        <button
          type="button"
          onClick={onOpenAccount}
          aria-label="Account menu"
          className="glass-control flex h-10 w-10 cursor-pointer items-center justify-center rounded-full text-[13px] font-semibold tracking-tight text-primary"
        >
          {initials}
        </button>
      </div>
    </header>
  );
}
