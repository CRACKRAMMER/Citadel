import { useEffect, useId, useRef, type ReactNode } from "react";
import { X } from "lucide-react";
import { useI18n } from "../lib/i18n";

interface ModalDialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  wide?: boolean;
  children: ReactNode;
}

export function ModalDialog({
  open,
  onClose,
  title,
  subtitle,
  wide = false,
  children
}: ModalDialogProps) {
  const { t } = useI18n();
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const pointerDownTargetRef = useRef<EventTarget | null>(null);
  const titleId = useId();

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open) {
      if (!dialog.open) {
        dialog.showModal();
      }
    } else if (dialog.open) {
      dialog.close();
    }
  }, [open]);

  const handleClose = () => {
    if (open) {
      onClose();
    }
  };

  // Fallback light-dismiss for browsers lacking closedby="any" support.
  const supportsClosedBy =
    typeof HTMLDialogElement !== "undefined" && "closedBy" in HTMLDialogElement.prototype;

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      className={`citadel-dialog ${wide ? "citadel-dialog-wide" : ""}`}
      {...(supportsClosedBy ? { closedby: "any" } : {})}
      onClose={handleClose}
      onPointerDown={(e) => {
        pointerDownTargetRef.current = e.target;
      }}
      onPointerUp={(e) => {
        const dialog = dialogRef.current;
        if (
          !supportsClosedBy &&
          dialog &&
          e.target === dialog &&
          pointerDownTargetRef.current === dialog
        ) {
          dialog.close();
        }
        pointerDownTargetRef.current = null;
      }}
    >
      <div
        className="flex items-start justify-between gap-4 px-5 py-4"
        style={{ borderBottom: "1px solid var(--border-subtle)" }}
      >
        <div>
          <h2 id={titleId} className="text-base font-semibold">
            {title}
          </h2>
          {subtitle && (
            <p className="mt-0.5 text-xs" style={{ color: "var(--text-secondary)" }}>
              {subtitle}
            </p>
          )}
        </div>
        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          className="citadel-btn-secondary px-2 py-1.5"
          aria-label={t("common.closeDialog")}
        >
          <X className="h-4 w-4" />
        </button>
      </div>
      <div className="overflow-y-auto px-5 py-4">{open ? children : null}</div>
    </dialog>
  );
}
