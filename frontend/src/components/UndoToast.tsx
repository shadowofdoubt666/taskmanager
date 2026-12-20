interface UndoToastProps {
  message: string;
  onUndo: () => void;
}

export function UndoToast({ message, onUndo }: UndoToastProps) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="toast-safe pointer-events-none fixed inset-x-0 z-50 flex justify-center px-5"
    >
      <div className="glass-elevated animate-sheet-in pointer-events-auto flex items-center gap-4 rounded-full px-5 py-3">
        <span className="text-[14px] font-medium text-primary">{message}</span>
        <button
          type="button"
          onClick={onUndo}
          className="cursor-pointer text-[14px] font-semibold text-accent hover:opacity-80"
        >
          Undo
        </button>
      </div>
    </div>
  );
}
