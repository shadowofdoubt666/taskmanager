import { forwardRef, useState } from "react";
import { Plus } from "lucide-react";

interface QuickAddBarProps {
  disabled: boolean;
  atQuota: boolean;
  maxLength: number;
  onAdd: (title: string) => Promise<void>;
}

export const QuickAddBar = forwardRef<HTMLInputElement, QuickAddBarProps>(function QuickAddBar(
  { disabled, atQuota, maxLength, onAdd },
  ref,
) {
  const [value, setValue] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const trimmed = value.trim();
  const isBlocked = disabled || atQuota || submitting;
  const showCounter = value.length >= Math.max(0, maxLength - 50);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!trimmed || isBlocked) return;

    const toCreate = trimmed;
    setValue("");
    setSubmitting(true);
    try {
      await onAdd(toCreate);
    } catch {
      // Restore draft if create failed so the user never loses typed text.
      setValue(toCreate);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form
      onSubmit={(e) => void handleSubmit(e)}
      className="glass-surface mb-4 flex min-h-[54px] items-center gap-2.5 rounded-[22px] px-4 py-2"
    >
      <Plus className="h-[18px] w-[18px] shrink-0 text-accent" aria-hidden="true" />
      <input
        ref={ref}
        type="text"
        value={value}
        onChange={(e) => setValue(e.target.value)}
        maxLength={maxLength}
        disabled={disabled || atQuota}
        placeholder={
          disabled
            ? "Offline — viewing cached tasks"
            : atQuota
              ? "Task limit reached"
              : "Add a task…"
        }
        aria-label="New task title"
        enterKeyHint="done"
        autoComplete="off"
        className="min-w-0 flex-1 bg-transparent py-1.5 text-[16px] text-primary placeholder:text-tertiary focus:outline-none disabled:cursor-not-allowed disabled:opacity-60"
      />

      {showCounter && (
        <span className="tnum shrink-0 text-[12px] text-tertiary">
          {value.length}/{maxLength}
        </span>
      )}

      {trimmed.length > 0 && !disabled && !atQuota && (
        <button
          type="submit"
          disabled={submitting}
          className="btn-primary shrink-0 cursor-pointer rounded-full px-3.5 py-1.5 text-[13px] font-semibold disabled:opacity-50"
        >
          Add
        </button>
      )}
    </form>
  );
});
