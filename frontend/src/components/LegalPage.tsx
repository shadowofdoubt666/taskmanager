import { ArrowLeft } from "lucide-react";

interface LegalPageProps {
  page: "privacy" | "terms";
  onBack: () => void;
}

export function LegalPage({ page, onBack }: LegalPageProps) {
  const isPrivacy = page === "privacy";

  return (
    <div className="liquid-canvas min-h-dvh px-5 py-8 safe-top safe-bottom">
      <div className="mx-auto w-full max-w-xl">
        <button
          type="button"
          onClick={onBack}
          className="glass-control mb-6 inline-flex cursor-pointer items-center gap-2 rounded-full px-4 py-2 text-[14px] font-medium text-primary"
        >
          <ArrowLeft className="h-4 w-4" />
          <span>Back</span>
        </button>

        <article className="glass-surface rounded-[28px] p-6 sm:p-8">
          <h1 className="text-[24px] font-semibold tracking-tight text-primary">
            {isPrivacy ? "Privacy Policy" : "Terms of Service"}
          </h1>

          {isPrivacy ? (
            <div className="mt-5 space-y-4 text-[14px] leading-relaxed text-secondary">
              <p>
                TaskManager is a minimalist, self-hosted task list designed around strict data
                minimization and security.
              </p>
              <section>
                <h2 className="text-[15px] font-semibold text-primary">1. Google Sign-In Scope</h2>
                <p className="mt-1">
                  We use Google OpenID Connect solely for authentication with the minimum scopes{" "}
                  <strong className="font-medium text-primary">openid, email, profile</strong>.
                  TaskManager never requests access to Google Tasks, Google Calendar, or any other
                  Google data, and never syncs tasks with Google.
                </p>
              </section>
              <section>
                <h2 className="text-[15px] font-semibold text-primary">2. Data Stored & Encryption</h2>
                <p className="mt-1">
                  We store your Google account identifier, email address, display name, hashed
                  session tokens, and your tasks. Every task title is encrypted at rest using
                  AES-256-GCM authenticated encryption bound to your user and task identifiers.
                </p>
              </section>
              <section>
                <h2 className="text-[15px] font-semibold text-primary">3. Offline Browser Cache</h2>
                <p className="mt-1">
                  For offline viewing as a PWA, a read-only copy of your task list is cached locally
                  in your browser&apos;s IndexedDB. Signing out, revoking sessions, or deleting your
                  account immediately wipes this local cache.
                </p>
              </section>
              <section>
                <h2 className="text-[15px] font-semibold text-primary">4. Deletion & Control</h2>
                <p className="mt-1">
                  You can delete individual tasks, clear completed tasks, sign out all devices, or
                  permanently delete your entire account at any time from the Account menu. Account
                  deletion immediately removes your profile, all tasks, and all active sessions.
                </p>
              </section>
            </div>
          ) : (
            <div className="mt-5 space-y-4 text-[14px] leading-relaxed text-secondary">
              <p>
                By using this TaskManager instance, you agree to the following straightforward
                terms.
              </p>
              <section>
                <h2 className="text-[15px] font-semibold text-primary">1. Acceptable Use</h2>
                <p className="mt-1">
                  TaskManager is provided for personal task tracking. Automated abuse, scraping,
                  denial-of-service attempts, or bypassing account quotas and rate limits are
                  prohibited.
                </p>
              </section>
              <section>
                <h2 className="text-[15px] font-semibold text-primary">2. Quotas & Availability</h2>
                <p className="mt-1">
                  Each account is subject to server-configured task and session quotas to keep the
                  self-hosted service fast and reliable. The service is provided &ldquo;as is&rdquo;
                  without warranty of uninterrupted availability.
                </p>
              </section>
              <section>
                <h2 className="text-[15px] font-semibold text-primary">3. Account Removal</h2>
                <p className="mt-1">
                  You may permanently delete your account and all stored tasks at any time via the
                  Account menu.
                </p>
              </section>
            </div>
          )}
        </article>
      </div>
    </div>
  );
}
