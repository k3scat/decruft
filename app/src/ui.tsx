import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import { formatSpace, unmeasuredNote } from "./format";
import { useI18n } from "./i18n";
import { type IgnoredCounts, SEVERITIES, type Severity, type Space } from "./types";

export function Badge({ severity, count }: { severity: Severity; count?: number }) {
  const { t } = useI18n();
  const label = t(`severity.${severity}`);
  return (
    <span className="badge" data-severity={severity}>
      {count === undefined ? label : t("severity.count", { count, severity: label })}
    </span>
  );
}

/** Such as "2 ignored (1 High, 1 Low)", shown next to every count that includes ignored findings; nothing when none is. */
export function IgnoredNote({ ignored }: { ignored: IgnoredCounts }) {
  const { t } = useI18n();
  const counts = SEVERITIES.flatMap((s) => (ignored[s] ? [[s, ignored[s]] as const] : []));
  if (counts.length === 0) return null;
  const total = counts.reduce((sum, [, n]) => sum + n, 0);
  const list = counts
    .map(([s, n]) => t("severity.count", { count: n, severity: t(`severity.${s}`) }))
    .join(t("list.separator"));
  return <span className="muted nowrap">{t("count.ignored", { count: total, list })}</span>;
}

export const hasIgnored = (ignored: IgnoredCounts) => Object.keys(ignored).length > 0;

export function SpaceSize({ space, label }: { space: Space; label?: string }) {
  const i18n = useI18n();
  return (
    <span className="size">
      {formatSpace(i18n, space)}
      {label && <span className="size-label"> {label}</span>}
      {space.unmeasured > 0 && <small>{unmeasuredNote(i18n, space)}</small>}
    </span>
  );
}

/** A value shown verbatim, such as a path or a thumbprint, with a button that copies it. */
export function Copyable({ label, value }: { label: string; value: string }) {
  const { t } = useI18n();
  const [result, setResult] = useState<"action.copied" | "action.copyFailed" | null>(null);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setResult("action.copied");
    } catch {
      setResult("action.copyFailed");
    }
    setTimeout(() => setResult(null), 1500);
  };
  return (
    <span className="copyable">
      <code>{value}</code>
      <button type="button" className="button subtle" onClick={copy}>
        {t(result ?? "action.copy")}
        <span className="sr-only"> {label}</span>
      </button>
      <span className="sr-only" role="status">
        {result && t(result)}
      </span>
    </span>
  );
}

export function Chevron() {
  return (
    <svg className="icon chevron" viewBox="0 0 16 16" aria-hidden="true">
      <path d="m4 6 4 4 4-4" />
    </svg>
  );
}

export function ShieldIcon() {
  return (
    <svg className="icon" viewBox="0 0 16 16" aria-hidden="true">
      <path d="M8 1.5 2.5 3.5v4c0 3.2 2.3 5.8 5.5 7 3.2-1.2 5.5-3.8 5.5-7v-4z" />
    </svg>
  );
}

export function ScanIcon({ spinning }: { spinning: boolean }) {
  return (
    <svg className={spinning ? "icon spin" : "icon"} viewBox="0 0 16 16" aria-hidden="true">
      <path d="M13.5 8a5.5 5.5 0 1 1-1.6-3.9M13.5 2v3h-3" />
    </svg>
  );
}

interface ScanButtonProps {
  scanning: boolean;
  onClick: () => void;
  className?: string;
  /** Tells apart several scan buttons on one page for screen readers. */
  target?: string;
  children: ReactNode;
}

export function ScanButton({ scanning, onClick, className = "", target, children }: ScanButtonProps) {
  const { t } = useI18n();
  return (
    <button type="button" className={`button ${className}`} onClick={onClick} disabled={scanning}>
      <ScanIcon spinning={scanning} />
      {scanning ? t("scan.scanning") : children}
      {target && <span className="sr-only"> {target}</span>}
    </button>
  );
}

interface ModalProps {
  title: string;
  /** While busy the dialog cannot be dismissed. */
  busy?: boolean;
  onClose: () => void;
  children: ReactNode;
}

/** A modal dialog, open while mounted. Focus returns to where it was, or to the page when that is gone. */
export function Modal({ title, busy = false, onClose, children }: ModalProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const trigger = document.activeElement;
    ref.current?.showModal();
    return () => {
      const target = trigger instanceof HTMLElement && trigger.isConnected ? trigger : document.querySelector("main");
      target?.focus();
    };
  }, []);
  return (
    <dialog
      ref={ref}
      className="dialog"
      aria-labelledby={titleId}
      aria-busy={busy}
      closedby={busy ? "none" : "closerequest"}
      onCancel={(e) => busy && e.preventDefault()}
      onClose={onClose}
    >
      <h2 id={titleId}>{title}</h2>
      {children}
    </dialog>
  );
}
