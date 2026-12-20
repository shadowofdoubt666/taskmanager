import { appUrl } from "../lib/basePath";

interface AuthScreenProps {
  authError: string | null;
  onNavigateLegal: (page: "privacy" | "terms") => void;
}

const ERROR_MESSAGES: Record<string, string> = {
  registration_closed: "New sign-ups are temporarily closed.",
  user_limit: "This server has reached its maximum user capacity.",
  cancelled: "Google sign-in was cancelled.",
  invalid_state: "Your sign-in session expired. Please try again.",
  rate_limited: "Too many sign-in attempts. Please wait a moment and try again.",
  failed: "Could not verify your Google account. Please try again.",
};

export function AuthScreen({ authError, onNavigateLegal }: AuthScreenProps) {
  const errText = authError ? ERROR_MESSAGES[authError] ?? "Sign-in failed. Please try again." : null;

  return (
    <div className="liquid-canvas flex min-h-dvh flex-col items-center justify-center px-5 py-10 safe-top safe-bottom">
      <main className="glass-surface w-full max-w-sm rounded-[32px] p-8 text-center animate-sheet-in">
        <div className="mx-auto mb-5 h-16 w-16 overflow-hidden rounded-[18px] shadow-lg">
          <img
            src={appUrl("/icons/icon-192.png")}
            alt="TaskManager"
            className="h-full w-full object-cover"
          />
        </div>

        <h1 className="text-[28px] font-semibold tracking-tight text-primary">Tasks</h1>
        <p className="mt-1.5 text-[15px] leading-relaxed text-secondary">
          Just your tasks. Nothing else.
        </p>

        {errText && (
          <div
            role="alert"
            className="mt-5 rounded-2xl bg-danger-soft px-4 py-3 text-[13px] font-medium text-danger"
          >
            {errText}
          </div>
        )}

        <a
          href={appUrl("/auth/google/start")}
          className="glass-control mt-7 flex min-h-[50px] w-full items-center justify-center gap-3 rounded-2xl px-5 py-3 text-[15px] font-semibold text-primary no-underline"
        >
          <svg className="h-5 w-5 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
            <path
              fill="#4285F4"
              d="M23.49 12.27c0-.79-.07-1.55-.2-2.27H12v4.3h6.45a5.52 5.52 0 0 1-2.39 3.62v3h3.87c2.26-2.08 3.56-5.15 3.56-8.65z"
            />
            <path
              fill="#34A853"
              d="M12 24c3.24 0 5.95-1.07 7.93-2.91l-3.87-3c-1.07.72-2.45 1.15-4.06 1.15-3.12 0-5.77-2.11-6.71-4.95H1.29v3.1A12 12 0 0 0 12 24z"
            />
            <path
              fill="#FBBC05"
              d="M5.29 14.29A7.2 7.2 0 0 1 4.91 12c0-.79.14-1.56.38-2.29v-3.1H1.29A12 12 0 0 0 0 12c0 1.94.46 3.77 1.29 5.39l4-3.1z"
            />
            <path
              fill="#EA4335"
              d="M12 4.76c1.76 0 3.34.61 4.58 1.8l3.44-3.44C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.29 6.61l4 3.1C6.23 6.87 8.88 4.76 12 4.76z"
            />
          </svg>
          <span>Continue with Google</span>
        </a>

        <p className="mt-4 text-[12px] leading-relaxed text-tertiary">
          Uses Google Sign-In only. Never accesses or syncs with Google Tasks.
        </p>

        <div className="mt-6 flex items-center justify-center gap-3 text-[12px] text-tertiary">
          <button
            type="button"
            onClick={() => onNavigateLegal("privacy")}
            className="cursor-pointer py-1 hover:text-primary"
          >
            Privacy
          </button>
          <span aria-hidden="true">·</span>
          <button
            type="button"
            onClick={() => onNavigateLegal("terms")}
            className="cursor-pointer py-1 hover:text-primary"
          >
            Terms
          </button>
        </div>
      </main>
    </div>
  );
}
