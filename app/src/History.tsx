import { invoke } from "@tauri-apps/api/core";
import { useEffect, useRef, useState } from "react";
import { isCode, moduleTitle } from "./format";
import { useI18n } from "./i18n";
import type { HistoryRecord, ModuleInfo } from "./types";
import { Modal, ShieldIcon } from "./ui";

export interface HistoryState {
  records: HistoryRecord[] | null;
  error: string | null;
}

/** Removals made with administrator rights, as the elevated helper listed them on request. */
export interface MachineHistory {
  records: HistoryRecord[];
  /** Older records that did not fit in the helper's response. */
  omitted: number;
}

type Listed = HistoryRecord & { machine: boolean };

type Request = { kind: "idle" } | { kind: "waiting" } | { kind: "declined" } | { kind: "failed"; error: string };

const stateLabel = (record: HistoryRecord) =>
  record.undone ? "history.undone" : record.reversible ? "history.undoable" : "history.permanent";

interface Props {
  modules: ModuleInfo[];
  history: HistoryState;
  machine: MachineHistory | null;
  onMachine: (machine: MachineHistory) => void;
  onReload: () => void;
  /** Called after an undo; resolves once the history shows it. */
  onUndone: (module: string) => Promise<void>;
}

export default function History({ modules, history: { records, error }, machine, onMachine, onReload, onUndone }: Props) {
  const [undoing, setUndoing] = useState<Listed | null>(null);
  const [request, setRequest] = useState<Request>({ kind: "idle" });
  const i18n = useI18n();
  const { t, bytes, dateTime } = i18n;
  const title = (id: string) => moduleTitle(i18n, modules.find((m) => m.id === id) ?? { id, title: id });

  const listed: Listed[] = [
    ...(records ?? []).map((record) => ({ ...record, machine: false })),
    ...(machine?.records ?? []).map((record) => ({ ...record, machine: true })),
  ].sort((a, b) => (a.id < b.id ? 1 : -1));

  const showMachine = async () => {
    setRequest({ kind: "waiting" });
    try {
      const response = await invoke<[HistoryRecord[], number] | null>("history_elevated");
      if (response) onMachine({ records: response[0], omitted: response[1] });
      setRequest({ kind: response ? "idle" : "declined" });
    } catch (e) {
      setRequest({ kind: "failed", error: String(e) });
    }
  };

  // The helper is not asked again: that would be another prompt, and the undo it reported is certain.
  const undone = (record: Listed) => {
    if (record.machine && machine) {
      onMachine({ ...machine, records: machine.records.map((r) => (r.id === record.id ? { ...r, undone: true } : r)) });
    }
    return onUndone(record.module);
  };

  return (
    <>
      <header className="header">
        <div>
          <h1>{t("nav.history")}</h1>
          <p className="muted">{t("history.intro")}</p>
          {!machine && <p className="muted">{t("history.machineIntro")}</p>}
        </div>
        {!machine && (
          <div className="header-actions">
            <button type="button" className="button" disabled={request.kind === "waiting"} onClick={showMachine}>
              <ShieldIcon />
              {t(request.kind === "waiting" ? "history.waiting" : "history.showMachine")}
            </button>
          </div>
        )}
      </header>
      {request.kind === "declined" && (
        <div className="notice" role="status">
          <strong>{t("approval.declined")}</strong>
          <p>{t("history.machineHidden")}</p>
        </div>
      )}
      {request.kind === "failed" && (
        <div className="notice error" role="alert">
          <strong>{t("history.machineError")}</strong>
          <p lang="en">{request.error}</p>
        </div>
      )}
      {machine && machine.omitted > 0 && (
        <p className="muted">{t("history.omitted", { count: machine.omitted })}</p>
      )}
      {error && (
        <div className="notice error" role="alert">
          <strong>{t("history.loadError")}</strong>
          <p lang="en">{error}</p>
          <button type="button" className="button" onClick={onReload}>
            {t("action.tryAgain")}
          </button>
        </div>
      )}
      {!records && !error && <p className="placeholder">{t("state.loading")}</p>}
      {records && listed.length === 0 && (
        <div className="notice">
          <strong>{t("history.empty")}</strong>
          <p>{t("history.emptyDetail")}</p>
        </div>
      )}
      {listed.length > 0 && (
        <ul className="records">
          {listed.map((record) => (
            <li key={record.id} className="record">
              <div className="record-head">
                <span className="pill">{t(stateLabel(record))}</span>
                {record.machine && <span className="pill">{t("history.machineWide")}</span>}
                <span className={isCode(record.subject) ? "subject mono" : "subject"}>{record.subject}</span>
                {record.freed_bytes != null && (
                  <span className="size">{t("history.freed", { size: bytes(record.freed_bytes) })}</span>
                )}
              </div>
              <p className="muted">
                <time dateTime={record.time}>{dateTime(record.time)}</time> · {title(record.module)}
              </p>
              <p lang="en">{record.summary}</p>
              {record.errors.length > 0 && (
                <div>
                  <p>{t("history.errors")}</p>
                  <ul className="errors">
                    {record.errors.map((error, i) => (
                      <li key={i} lang="en">
                        {error}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {record.reversible && !record.undone && (
                <button type="button" className="button" onClick={() => setUndoing(record)}>
                  {record.machine && <ShieldIcon />}
                  {t("history.undo")}
                  <span className="sr-only"> {t("history.undoTarget", { subject: record.subject })}</span>
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {undoing && <UndoDialog record={undoing} onClose={() => setUndoing(null)} onUndone={() => undone(undoing)} />}
    </>
  );
}

interface UndoProps {
  record: Listed;
  onClose: () => void;
  onUndone: () => Promise<void>;
}

function UndoDialog({ record, onClose, onUndone }: UndoProps) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [declined, setDeclined] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);

  useEffect(() => cancelRef.current?.focus(), [error, declined]);

  const undo = async () => {
    setBusy(true);
    setDeclined(false);
    setError(null);
    try {
      if (!(await invoke<boolean>("undo", { id: record.id }))) {
        setDeclined(true);
        setBusy(false);
        return;
      }
    } catch (e) {
      setError(String(e));
      setBusy(false);
      return;
    }
    await onUndone();
    onClose();
  };

  return (
    <Modal title={t("history.undoTitle")} busy={busy} onClose={onClose}>
      <div className="dialog-body">
        <p className={isCode(record.subject) ? "dialog-subject mono" : "dialog-subject"}>{record.subject}</p>
        <p>{t("history.undoDetail")}</p>
        {record.machine && <p>{t("approval.prompt")}</p>}
        {declined && (
          <div className="notice" role="status">
            <strong>{t("approval.declined")}</strong>
            <p>{t("approval.nothingChanged")}</p>
          </div>
        )}
        {error && (
          <div className="notice error" role="alert">
            <strong>{t("history.undoFailed")}</strong>
            <p lang="en">{error}</p>
          </div>
        )}
      </div>
      <div className="dialog-actions">
        <button type="button" className="button accent" disabled={busy} onClick={undo}>
          {t(busy ? (record.machine ? "history.waitingShort" : "history.undoing") : "history.undoConfirm")}
        </button>
        <button ref={cancelRef} type="button" className="button" disabled={busy} onClick={onClose}>
          {t("action.cancel")}
        </button>
      </div>
    </Modal>
  );
}
