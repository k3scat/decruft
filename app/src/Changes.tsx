import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useRef, useState } from "react";
import { isCode, moduleTitle } from "./format";
import { Named, useI18n } from "./i18n";
import { IgnoredLabel } from "./Ignore";
import { LastChecked, type useSchedule } from "./Schedule";
import { type Baseline, type Change, type Diff, ignoredCounts, type ModuleInfo } from "./types";
import { Badge, hasIgnored, IgnoredNote, Modal } from "./ui";

interface Comparison {
  diff: Diff;
  /** Why the ignore list could not be read; no change is then labelled ignored. */
  ignoreError: string | null;
}

type Task =
  | { kind: "idle" | "saving" | "comparing" }
  | { kind: "saved"; findings: number }
  | { kind: "failed"; what: "changes.saveFailed" | "changes.compareFailed"; error: string };

/** The baseline and the last comparison, kept by the app so that they outlive the view. */
export function useChanges() {
  /** `undefined` until read, `null` when none was saved. */
  const [baseline, setBaseline] = useState<Baseline | null | undefined>(undefined);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [task, setTask] = useState<Task>({ kind: "idle" });

  const load = useCallback(async () => {
    try {
      setBaseline(await invoke<Baseline | null>("baseline_show"));
      setLoadError(null);
    } catch (e) {
      setLoadError(String(e));
    }
  }, []);

  const save = async () => {
    setTask({ kind: "saving" });
    try {
      const saved = await invoke<Baseline>("baseline_save");
      setBaseline(saved);
      setLoadError(null);
      setComparison(null);
      setTask({ kind: "saved", findings: saved.findings.length });
    } catch (e) {
      setTask({ kind: "failed", what: "changes.saveFailed", error: String(e) });
    }
  };

  const compare = async () => {
    setTask({ kind: "comparing" });
    try {
      const [diff, ignoreError] = await invoke<[Diff, string | null]>("diff");
      setComparison({ diff, ignoreError });
      setTask({ kind: "idle" });
    } catch (e) {
      setTask({ kind: "failed", what: "changes.compareFailed", error: String(e) });
    }
  };

  return { baseline, loadError, comparison, task, load, save, compare };
}

interface Props {
  modules: ModuleInfo[];
  changes: ReturnType<typeof useChanges>;
  schedule: ReturnType<typeof useSchedule>;
}

export default function Changes({ modules, changes, schedule }: Props) {
  const i18n = useI18n();
  const { t, rich, dateTime } = i18n;
  const { baseline, loadError, comparison, task, load, save, compare } = changes;
  const [confirming, setConfirming] = useState(false);
  const busy = task.kind === "saving" || task.kind === "comparing";
  const titles = (ids: string[]) =>
    i18n.list(ids.map((id) => moduleTitle(i18n, modules.find((m) => m.id === id) ?? { id, title: id })));

  useEffect(() => {
    if (baseline === undefined) load();
  }, [baseline, load]);

  const loadSchedule = schedule.load;
  useEffect(() => {
    loadSchedule();
  }, [loadSchedule]);
  // A check against an earlier baseline says nothing about this one.
  const last = schedule.schedule?.last;

  return (
    <>
      <header className="header">
        <div>
          <h1>{t("nav.changes")}</h1>
          <p className="muted">{t("changes.intro")}</p>
          <p className="muted">{t("changes.notTamperProof")}</p>
        </div>
        {baseline && (
          <div className="header-actions">
            <button type="button" className="button" disabled={busy} onClick={() => setConfirming(true)}>
              {t("changes.replace")}
            </button>
            <button type="button" className="button accent" disabled={busy} onClick={compare}>
              {t(task.kind === "comparing" ? "changes.comparing" : "changes.compare")}
            </button>
          </div>
        )}
      </header>

      {loadError && (
        <div className="notice error" role="alert">
          <strong>{t("changes.loadError")}</strong>
          <p lang="en">{loadError}</p>
          <button type="button" className="button" onClick={load}>
            {t("action.tryAgain")}
          </button>
        </div>
      )}
      {baseline === undefined && !loadError && <p className="placeholder">{t("state.loading")}</p>}
      {baseline === null && (
        <div className="notice">
          <strong>{t("changes.noBaseline")}</strong>
          <p>{t("changes.noBaselineDetail")}</p>
          <button type="button" className="button accent" disabled={busy} onClick={save}>
            {t(task.kind === "saving" ? "changes.saving" : "changes.save")}
          </button>
        </div>
      )}
      {baseline && (
        <p>
          {rich("changes.taken", {
            time: <time dateTime={baseline.taken}>{dateTime(baseline.taken)}</time>,
            findings: t("count.findings", { count: baseline.findings.length }),
            modules: titles(baseline.modules),
          })}
        </p>
      )}
      {baseline && last && new Date(last.checked) >= new Date(baseline.taken) && (
        <LastChecked last={last} modules={modules} lead="changes.lastChecked" />
      )}

      {busy && <div className="progress" aria-hidden="true" />}
      <div role="status">
        {task.kind === "saving" && <p>{t("changes.savingStatus")}</p>}
        {task.kind === "comparing" && <p>{t("changes.comparingStatus")}</p>}
        {task.kind === "saved" && (
          <p>{t("changes.saved", { findings: t("count.findings", { count: task.findings }) })}</p>
        )}
      </div>
      {task.kind === "failed" && (
        <div className="notice error" role="alert">
          <strong>{t(task.what)}</strong>
          <p lang="en">{task.error}</p>
        </div>
      )}

      {comparison && <Result comparison={comparison} titles={titles} />}

      {confirming && baseline && (
        <ReplaceDialog
          taken={baseline.taken}
          onClose={() => setConfirming(false)}
          onReplace={() => {
            setConfirming(false);
            save();
          }}
        />
      )}
    </>
  );
}

/** Module titles, by id. */
type Titles = (ids: string[]) => string;

function Result({ comparison: { diff, ignoreError }, titles }: { comparison: Comparison; titles: Titles }) {
  const { t, rich } = useI18n();
  const sections = [
    ["changes.new", diff.new],
    ["changes.resolved", diff.resolved],
    ["changes.severityChanged", diff.severity_changed],
  ] as const;
  const counts = {
    new: diff.new.length,
    resolved: diff.resolved.length,
    changed: diff.severity_changed.length,
    unchanged: diff.unchanged.total,
  };
  return (
    <div className="results">
      {ignoreError && (
        <div className="notice error" role="alert">
          <strong>{t("app.ignoreError")}</strong>
          <p>
            {t("changes.ignoreErrorDetail")} <span lang="en">{ignoreError}</span>
          </p>
        </div>
      )}
      <p>
        {hasIgnored(diff.unchanged.ignored)
          ? rich("changes.summaryIgnored", { ...counts, ignored: <IgnoredNote ignored={diff.unchanged.ignored} /> })
          : t("changes.summary", counts)}
      </p>
      {diff.unknown.map((unknown) => (
        <div key={unknown.module} className="notice error" role="alert">
          <strong>{t("changes.unknown", { module: titles([unknown.module]) })}</strong>
          <p>
            {t("changes.unknownDetail", { count: unknown.baseline_findings })} <span lang="en">{unknown.error}</span>
          </p>
        </div>
      ))}
      {diff.not_covered.length > 0 && (
        <div className="notice">
          <strong>{t("changes.notCovered", { modules: titles(diff.not_covered) })}</strong>
          <p>{t("changes.notCoveredDetail")}</p>
        </div>
      )}
      {sections.map(([heading, changes]) => (
        <Section key={heading} heading={t(heading)} changes={changes} titles={titles} />
      ))}
    </div>
  );
}

function Section({ heading, changes, titles }: { heading: string; changes: Change[]; titles: Titles }) {
  const { t } = useI18n();
  const ignored = ignoredCounts(changes);
  return (
    <section className="changes">
      <h2>
        {t("changes.section", { heading, count: changes.length })}
        {hasIgnored(ignored) && (
          <>
            {" · "}
            <IgnoredNote ignored={ignored} />
          </>
        )}
      </h2>
      {changes.length === 0 ? (
        <p className="muted">{t("state.none")}</p>
      ) : (
        <ul className="records">
          {changes.map((change) => (
            <ChangeRow key={`${change.module}\n${change.rule}\n${change.subject_id}`} change={change} titles={titles} />
          ))}
        </ul>
      )}
    </section>
  );
}

function ChangeRow({ change, titles }: { change: Change; titles: Titles }) {
  const { t } = useI18n();
  const title = <Named k={`rule.${change.rule}`} english={change.title} />;
  return (
    <li className="record">
      <div className="record-head">
        {change.baseline_severity && (
          <>
            <Badge severity={change.baseline_severity} />
            <span aria-hidden="true">→</span>
            <span className="sr-only">{t("changes.now")}</span>
          </>
        )}
        <Badge severity={change.severity} />
        <span className={isCode(change.subject) ? "subject mono" : "subject"}>{change.subject || title}</span>
        {change.ignored && <span className="pill">{t("ignore.pill")}</span>}
      </div>
      <p className="muted">
        {title} · {titles([change.module])} · <code className="rule">{change.rule}</code>
      </p>
      {change.ignored && (
        <p className="muted">
          <IgnoredLabel ignored={change.ignored} />
        </p>
      )}
    </li>
  );
}

function ReplaceDialog({ taken, onClose, onReplace }: { taken: string; onClose: () => void; onReplace: () => void }) {
  const { t, dateTime } = useI18n();
  const cancelRef = useRef<HTMLButtonElement>(null);
  useEffect(() => cancelRef.current?.focus(), []);
  return (
    <Modal title={t("changes.replaceTitle")} onClose={onClose}>
      <div className="dialog-body">
        <p>{t("changes.replaceDetail", { time: dateTime(taken) })}</p>
      </div>
      <div className="dialog-actions">
        <button type="button" className="button accent" onClick={onReplace}>
          {t("changes.replaceConfirm")}
        </button>
        <button ref={cancelRef} type="button" className="button" onClick={onClose}>
          {t("action.cancel")}
        </button>
      </div>
    </Modal>
  );
}
