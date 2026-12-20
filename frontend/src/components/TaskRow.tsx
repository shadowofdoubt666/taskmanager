import { useEffect, useRef, useState } from "react";
import { Check, X } from "lucide-react";
import type { TaskItem } from "../lib/api";

interface TaskRowProps {
  task: TaskItem;
  disabled: boolean;
  maxLength: number;
  isFirst: boolean;
  onToggle: (task: TaskItem) => void;
  onRename: (task: TaskItem, nextTitle: string) => Promise<void>;
  onDelete: (task: TaskItem) => void;
}

export function TaskRow({
  task,
  disabled,
  maxLength,
  isFirst,
  onToggle,
  onRename,
  onDelete,
}: TaskRowProps) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(task.title);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!editing) {
      setDraft(task.title);
    }
  }, [task.title, editing]);

  useEffect(() => {
    if (editing && inputRef.current) {
      inputRef.current.focus();
      const end = inputRef.current.value.length;
      inputRef.current.setSelectionRange(end, end);
    }
  }, [editing]);

  function beginEdit() {
    if (disabled || task.completed) return;
    setDraft(task.title);
    setEditing(true);
  }

  function cancelEdit() {
    setDraft(task.title);
    setEditing(false);
  }

  async function commitEdit() {
    const trimmed = draft.trim();
    setEditing(false);
    if (!trimmed || trimmed === task.title) {
      setDraft(task.title);
      return;
    }
    try {
      await onRename(task, trimmed);
    } catch {
      setDraft(task.title);
    }
  }

  return (
    <li
      className={`task-row group flex items-start gap-1.5 px-2.5 py-1.5 ${
        isFirst ? "" : "border-t glass-divider"
      }`}
    >
      <button
        type="button"
        role="checkbox"
        aria-checked={task.completed}
        aria-label={task.completed ? `Mark "${task.title}" incomplete` : `Mark "${task.title}" complete`}
        disabled={disabled}
        onClick={() => onToggle(task)}
        className="flex h-10 w-10 shrink-0 cursor-pointer items-center justify-center rounded-full disabled:cursor-not-allowed disabled:opacity-45"
      >
        <span
          className={`task-checkbox flex h-[22px] w-[22px] items-center justify-center rounded-full ${
            task.completed ? "task-checkbox-checked" : ""
          }`}
        >
          {task.completed && <Check className="h-3.5 w-3.5 stroke-[2.75]" />}
        </span>
      </button>

      <div className="min-w-0 flex-1 py-2">
        {editing ? (
          <input
            ref={inputRef}
            type="text"
            value={draft}
            maxLength={maxLength}
            onChange={(e) => setDraft(e.target.value)}
            onBlur={() => void commitEdit()}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                void commitEdit();
              } else if (e.key === "Escape") {
                e.preventDefault();
                e.stopPropagation();
                cancelEdit();
              }
            }}
            aria-label="Edit task title"
            className="w-full rounded-lg bg-accent-soft px-2 py-0.5 text-[16px] leading-snug text-primary focus:outline-none"
          />
        ) : (
          <button
            type="button"
            disabled={disabled || task.completed}
            onClick={beginEdit}
            className={`w-full text-left text-[16px] leading-snug break-words ${
              task.completed
                ? "cursor-default line-through text-tertiary"
                : disabled
                  ? "cursor-default text-primary"
                  : "cursor-text text-primary"
            }`}
          >
            {task.title}
          </button>
        )}
      </div>

      <button
        type="button"
        disabled={disabled}
        onClick={() => onDelete(task)}
        aria-label={`Delete "${task.title}"`}
        className="flex h-10 w-10 shrink-0 cursor-pointer items-center justify-center rounded-full text-tertiary opacity-65 transition-opacity hover:text-danger focus-visible:opacity-100 disabled:pointer-events-none disabled:opacity-0 sm:opacity-0 sm:group-hover:opacity-100"
      >
        <X className="h-4 w-4" />
      </button>
    </li>
  );
}
