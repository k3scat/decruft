import { invoke } from "@tauri-apps/api/core";
import { useEffect, useId, useRef, useState } from "react";
import { isCode, ruleTitle } from "./format";
import { Named, useI18n } from "./i18n";
import { type Finding, type Ignored, MAX_REASON } from "./types";
import { Modal } from "./ui";

export interface IgnoreHandlers {
  onIgnore: (finding: Finding) => void;
  /** Rejects with the reason when the ignore list could not be changed. */
  onStopIgnoring: (finding: Finding) => Promise<void>;
}

interface ActionsProps {
  findings: Finding[];
  handlers: IgnoreHandlers;
  /** Their row already shows why they are ignored. */
  labelled: boolean;
}

/** Ignore or stop ignoring each finding about one thing; each is named when there are several. */
export function IgnoreActions({ findings, handlers, labelled }: ActionsProps) {
  const named = findings.length > 1;
  return findings.map((finding, i) => (
    <IgnoreAction key={i} finding={finding} named={named} labelled={labelled} handlers={handlers} />
  ));
}

interface ActionProps {
  finding: Finding;
  named: boolean;
  labelled: boolean;
  handlers: IgnoreHandlers;
}

function IgnoreAction({ finding, named, labelled, handlers }: ActionProps) {
  const i18n = useI18n();
  const { t } = i18n;
  const title = ruleTitle(i18n, finding);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { ignored } = finding;
  const stop = async () => {
    setBusy(true);
    setError(null);
    try {
      await handlers.onStopIgnoring(finding);
    } catch (e) {
      setError(String(e));
      setBusy(false);
    }
  };
  return (
    <>
      {(named || (ignored && !labelled)) && (
        <p>
          {named && (
            <strong>
              <Named k={`rule.${finding.rule}`} english={finding.title} />
              {ignored && t("list.colon")}
            </strong>
          )}
          {ignored && <IgnoredLabel ignored={ignored} />}
        </p>
      )}
      {ignored ? (
        <button type="button" className="button" disabled={busy} onClick={stop}>
          {t("ignore.stop")}
          <span className="sr-only"> {title}</span>
        </button>
      ) : (
        <button type="button" className="button" onClick={() => handlers.onIgnore(finding)}>
          {t("ignore.action")}
          <span className="sr-only"> {title}</span>
        </button>
      )}
      {error && (
        <p className="failed" role="alert" lang="en">
          {error}
        </p>
      )}
    </>
  );
}

export function IgnoredLabel({ ignored }: { ignored: Ignored }) {
  const { rich, date } = useI18n();
  return rich("ignore.label", {
    date: <time dateTime={ignored.added}>{date(ignored.added)}</time>,
    reason: ignored.reason,
  });
}

// The ignore list refuses control characters, line breaks among them, as the core's `char::is_control` does.
const oneLine = (text: string) => text.replace(/\p{Cc}+/gu, " ");

interface DialogProps {
  finding: Finding;
  onClose: () => void;
  onIgnored: (finding: Finding, ignored: Ignored) => void;
}

export function IgnoreDialog({ finding, onClose, onIgnored }: DialogProps) {
  const { t } = useI18n();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const reasonRef = useRef<HTMLTextAreaElement>(null);
  const statusRef = useRef<HTMLParagraphElement>(null);
  const reasonId = useId();
  const hintId = useId();

  useEffect(() => (busy ? statusRef : reasonRef).current?.focus(), [busy]);

  const ignore = async () => {
    setBusy(true);
    setError(null);
    try {
      const { module, rule, subject_id: subjectId } = finding;
      const ignored = await invoke<Ignored>("ignore_add", { module, rule, subjectId, reason: reason.trim() });
      onIgnored(finding, ignored);
      onClose();
    } catch (e) {
      setError(String(e));
      setBusy(false);
    }
  };

  return (
    <Modal title={t("ignore.title")} busy={busy} onClose={onClose}>
      <form
        className="dialog-form"
        onSubmit={(e) => {
          e.preventDefault();
          ignore();
        }}
      >
        <div className="dialog-body">
          <div>
            <p className={isCode(finding.subject) ? "dialog-subject mono" : "dialog-subject"}>
              {finding.subject || <Named k={`rule.${finding.rule}`} english={finding.title} />}
            </p>
            <p className="muted">
              <Named k={`rule.${finding.rule}`} english={finding.title} /> · <code className="rule">{finding.rule}</code>
            </p>
          </div>
          <p>{t("ignore.explain")}</p>
          <div className="field">
            <label htmlFor={reasonId}>{t("ignore.reason")}</label>
            <textarea
              ref={reasonRef}
              id={reasonId}
              rows={3}
              required
              maxLength={MAX_REASON}
              aria-describedby={hintId}
              value={reason}
              disabled={busy}
              onChange={(e) => setReason(oneLine(e.target.value))}
            />
            <p id={hintId} className="muted">
              {t("ignore.hint", { length: reason.length, max: MAX_REASON })}
            </p>
          </div>
          {busy && (
            <p ref={statusRef} role="status" tabIndex={-1}>
              {t("ignore.checking")}
            </p>
          )}
          {error && (
            <div className="notice error" role="alert">
              <strong>{t("ignore.failed")}</strong>
              <p lang="en">{error}</p>
            </div>
          )}
        </div>
        <div className="dialog-actions">
          <button type="submit" className="button accent" disabled={busy || !reason.trim()}>
            {t("ignore.submit")}
          </button>
          <button type="button" className="button" disabled={busy} onClick={onClose}>
            {t("action.cancel")}
          </button>
        </div>
      </form>
    </Modal>
  );
}
