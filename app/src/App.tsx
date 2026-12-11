import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Changes, { useChanges } from "./Changes";
import type { FindingActions } from "./FindingRow";
import { moduleTitle } from "./format";
import History, { type HistoryState, type MachineHistory } from "./History";
import { useI18n } from "./i18n";
import { IgnoreDialog } from "./Ignore";
import ModuleView from "./ModuleView";
import Overview from "./Overview";
import { RemoveDialog, RemoveManyDialog } from "./Removal";
import { useSchedule } from "./Schedule";
import Settings from "./Settings";
import {
  type Finding,
  type HistoryRecord,
  type Ignored,
  ignoredCounts,
  type ModuleInfo,
  NOT_SCANNED,
  type ScanState,
  sameFinding,
} from "./types";
import { hasIgnored, IgnoredNote, ScanIcon } from "./ui";

function NavState({ scan }: { scan: ScanState }) {
  const { t, number } = useI18n();
  if (scan.scanning) {
    return (
      <span className="nav-state" role="img" aria-label={t("nav.scanning")}>
        <ScanIcon spinning />
      </span>
    );
  }
  if (scan.error) return <span className="nav-state failed">{t("nav.failed")}</span>;
  if (!scan.findings) return null;
  const ignored = ignoredCounts(scan.findings);
  const count = scan.findings.length;
  return (
    <>
      <span className="nav-state">
        <span aria-hidden="true">{number(count)}</span>
        <span className="sr-only">{t("count.findings", { count })}</span>
      </span>
      {hasIgnored(ignored) && (
        <span className="nav-sub">
          <IgnoredNote ignored={ignored} />
        </span>
      )}
    </>
  );
}

const CHANGES = ":changes";
const HISTORY = ":history";
const SETTINGS = ":settings";

export default function App() {
  const i18n = useI18n();
  const { t } = i18n;
  const [modules, setModules] = useState<ModuleInfo[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [scans, setScans] = useState<Record<string, ScanState>>({});
  const [view, setView] = useState<string | null>(null);
  const [history, setHistory] = useState<HistoryState>({ records: null, error: null });
  const [machine, setMachine] = useState<MachineHistory | null>(null);
  const [removing, setRemoving] = useState<Finding | null>(null);
  const [removingMany, setRemovingMany] = useState<Finding[] | null>(null);
  const [ignoring, setIgnoring] = useState<Finding | null>(null);
  const changes = useChanges();
  const schedule = useSchedule();
  const mainRef = useRef<HTMLElement>(null);

  // Started from the scheduled check's notification, or asked by a later launch from it, the app shows what changed.
  useEffect(() => {
    changes.load();
    const openChanges = () =>
      invoke<boolean>("open_changes").then((open) => {
        if (open) {
          setView(CHANGES);
          changes.compare();
        }
      });
    openChanges();
    const unlisten = listen("open-changes", openChanges);
    return () => {
      unlisten.then((stop) => stop());
    };
  }, []);

  const scan = useCallback(async (id: string) => {
    const update = (patch: Partial<ScanState>) =>
      setScans((scans) => ({ ...scans, [id]: { ...NOT_SCANNED, ...scans[id], ...patch } }));
    update({ scanning: true, error: null });
    try {
      const [findings, ignoreError] = await invoke<[Finding[], string | null]>("scan", { module: id });
      update({ findings, ignoreError, scannedAt: new Date(), scanning: false });
    } catch (e) {
      update({ findings: null, error: String(e), ignoreError: null, scanning: false });
    }
  }, []);

  /** Relabels a finding as the ignore list now has it, without scanning again. */
  const label = useCallback((target: Finding, ignored?: Ignored) => {
    setScans((scans) => {
      const scan = scans[target.module];
      if (!scan?.findings) return scans;
      const findings = scan.findings.map((f) => (sameFinding(f, target) ? { ...f, ignored } : f));
      return { ...scans, [target.module]: { ...scan, findings } };
    });
  }, []);

  const actions: FindingActions = useMemo(
    () => ({
      onRemove: setRemoving,
      onRemoveMany: setRemovingMany,
      onIgnore: setIgnoring,
      onStopIgnoring: async (finding) => {
        const { module, rule, subject_id: subjectId } = finding;
        await invoke("ignore_remove", { module, rule, subjectId });
        label(finding);
      },
    }),
    [label],
  );

  const loadHistory = useCallback(async () => {
    try {
      setHistory({ records: await invoke<HistoryRecord[]>("history"), error: null });
    } catch (e) {
      setHistory({ records: null, error: String(e) });
    }
  }, []);

  const refresh = useCallback(
    (module: string) => {
      scan(module);
      return loadHistory();
    },
    [scan, loadHistory],
  );

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  useEffect(() => {
    invoke<ModuleInfo[]>("modules").then(
      (list) => {
        setModules(list);
        for (const module of list) scan(module.id);
      },
      (e) => setLoadError(String(e)),
    );
  }, [scan]);

  useEffect(() => {
    window.scrollTo(0, 0);
    mainRef.current?.focus({ preventScroll: true });
  }, [view]);

  const current = modules?.find((m) => m.id === view);
  const ignoreError = Object.values(scans).find((s) => s.ignoreError)?.ignoreError;
  const nav = (id: string | null, label: string, state?: ScanState) => (
    <li key={id ?? ""}>
      <button type="button" className="nav-item" aria-current={view === id ? "page" : undefined} onClick={() => setView(id)}>
        <span className="nav-label">{label}</span>
        {state && <NavState scan={state} />}
      </button>
    </li>
  );

  return (
    <div className="shell">
      <nav className="nav" aria-label={t("nav.sections")}>
        <ul>
          {nav(null, t("nav.overview"))}
          {modules?.map((m) => nav(m.id, moduleTitle(i18n, m), scans[m.id] ?? NOT_SCANNED))}
          {nav(CHANGES, t("nav.changes"))}
          {nav(HISTORY, t("nav.history"))}
          {nav(SETTINGS, t("nav.settings"))}
        </ul>
      </nav>
      <main ref={mainRef} tabIndex={-1} className="content">
        {loadError && (
          <div className="notice error" role="alert">
            <strong>{t("app.modulesError")}</strong>
            <p lang="en">{loadError}</p>
          </div>
        )}
        {ignoreError && (
          <div className="notice error" role="alert">
            <strong>{t("app.ignoreError")}</strong>
            <p>
              {t("app.ignoreErrorDetail")} <span lang="en">{ignoreError}</span>
            </p>
          </div>
        )}
        {view === SETTINGS ? (
          <Settings
            schedule={schedule}
            hasBaseline={changes.baseline === undefined ? undefined : changes.baseline !== null}
            modules={modules ?? []}
          />
        ) : (
          modules &&
          (view === CHANGES ? (
            <Changes modules={modules} changes={changes} schedule={schedule} />
          ) : view === HISTORY ? (
            <History
              modules={modules}
              history={history}
              machine={machine}
              onMachine={setMachine}
              onReload={loadHistory}
              onUndone={refresh}
            />
          ) : current ? (
            <ModuleView
              key={current.id}
              module={current}
              scan={scans[current.id] ?? NOT_SCANNED}
              onScan={() => scan(current.id)}
              actions={actions}
            />
          ) : (
            <Overview
              modules={modules}
              scans={scans}
              onOpen={setView}
              onScan={scan}
              onScanAll={() => modules.filter((m) => !scans[m.id]?.scanning).forEach((m) => scan(m.id))}
            />
          ))
        )}
      </main>
      {removing && (
        <RemoveDialog
          finding={removing}
          onClose={() => setRemoving(null)}
          onApplied={(module, elevated) => {
            // The machine-wide list is now out of date; reading it again needs another approval.
            if (elevated) setMachine(null);
            refresh(module);
          }}
        />
      )}
      {removingMany && (
        <RemoveManyDialog
          findings={removingMany}
          onClose={() => setRemovingMany(null)}
          onApplied={(module, elevated) => {
            if (elevated) setMachine(null);
            refresh(module);
          }}
        />
      )}
      {ignoring && <IgnoreDialog finding={ignoring} onClose={() => setIgnoring(null)} onIgnored={label} />}
    </div>
  );
}
