import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useId, useState } from "react";
import { moduleTitle } from "./format";
import { type I18n, useI18n } from "./i18n";
import type { Frequency, LastCheck, ModuleInfo, Schedule } from "./types";

type Failure = { what: "schedule.loadError" | "schedule.setFailed"; error: string };

/** The scheduled check and the last one that ran, kept by the app for Settings and Changes. */
export function useSchedule() {
  const [schedule, setSchedule] = useState<Schedule | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setSchedule(await invoke<Schedule>("schedule_show"));
      setFailure(null);
    } catch (e) {
      setFailure({ what: "schedule.loadError", error: String(e) });
    }
  }, []);

  const set = async (frequency: Frequency | null) => {
    setBusy(true);
    try {
      setSchedule(await invoke<Schedule>("schedule_set", { frequency }));
      setFailure(null);
    } catch (e) {
      setFailure({ what: "schedule.setFailed", error: String(e) });
    } finally {
      setBusy(false);
    }
  };

  return { schedule, failure, busy, load, set };
}

function result(i18n: I18n, { outcome }: LastCheck) {
  const { t } = i18n;
  switch (outcome.kind) {
    case "no_baseline":
      return t("schedule.resultNoBaseline");
    case "nothing_new":
      return t("schedule.resultNothingNew");
    case "changed":
      return t("schedule.resultChanged", { count: outcome.count, severity: t(`severity.${outcome.highest}`) });
    case "failed":
      return t("schedule.resultFailed");
  }
}

/** When the scheduled check last ran, what it found and what kept it from comparing or notifying. */
export function LastChecked({ last, modules, lead }: { last: LastCheck; modules: ModuleInfo[]; lead: "schedule.last" | "changes.lastChecked" }) {
  const i18n = useI18n();
  const { t, rich, dateTime, list } = i18n;
  const titles = (ids: string[]) => list(ids.map((id) => moduleTitle(i18n, modules.find((m) => m.id === id) ?? { id, title: id })));
  return (
    <>
      <p>
        {rich(lead, {
          time: <time dateTime={last.checked}>{dateTime(last.checked)}</time>,
          result: result(i18n, last),
        })}
      </p>
      {last.outcome.kind === "failed" && (
        <p className="muted" lang="en">
          {last.outcome.error}
        </p>
      )}
      {last.not_compared && last.not_compared.length > 0 && (
        <p className="muted">{t("schedule.notCompared", { modules: titles(last.not_compared) })}</p>
      )}
      {last.notify_error && (
        <p className="muted">
          {t("schedule.notifyFailed")} <span lang="en">{last.notify_error}</span>
        </p>
      )}
    </>
  );
}

interface Props {
  state: ReturnType<typeof useSchedule>;
  /** `undefined` until known. */
  hasBaseline: boolean | undefined;
  modules: ModuleInfo[];
}

/** The Settings row that turns the scheduled check off or sets how often it runs. */
export function ScheduleSetting({ state: { schedule, failure, busy, load, set }, hasBaseline, modules }: Props) {
  const { t } = useI18n();
  const id = useId();
  useEffect(() => {
    load();
  }, [load]);
  const task = schedule?.task;
  const value = !task ? "off" : (task.frequency ?? "custom");
  const canEnable = hasBaseline === true;

  return (
    <li className="setting">
      <div>
        <label htmlFor={id}>{t("schedule.title")}</label>
        <p className="muted">{t("schedule.intro")}</p>
        <p className="muted">{t("changes.notTamperProof")}</p>
        {!task && hasBaseline === false && <p>{t("schedule.noBaseline")}</p>}
        {task && !task.enabled && <p>{t("schedule.disabled")}</p>}
        {task?.changed && <p className="failed">{t("schedule.changed")}</p>}
        {task?.elsewhere && (
          <p>
            {t("schedule.elsewhere")} <code>{task.program}</code>
          </p>
        )}
        {task?.writable && <p className="failed">{t("schedule.writable")}</p>}
        {schedule?.last ? (
          <LastChecked last={schedule.last} modules={modules} lead="schedule.last" />
        ) : (
          schedule && !schedule.last_error && <p>{t("schedule.lastNone")}</p>
        )}
        {schedule?.last_error && (
          <p>
            {t("schedule.lastError")} <span lang="en">{schedule.last_error}</span>
          </p>
        )}
        {failure && (
          <div className="notice error" role="alert">
            <strong>{t(failure.what)}</strong>
            <p lang="en">{failure.error}</p>
          </div>
        )}
      </div>
      <select
        id={id}
        className="select"
        value={value}
        disabled={busy || (!schedule && !failure) || (value === "off" && !canEnable)}
        onChange={(e) => {
          const next = e.target.value;
          set(next === "daily" || next === "weekly" ? next : null);
        }}
      >
        <option value="off">{t("schedule.off")}</option>
        <option value="weekly" disabled={!canEnable}>
          {t("schedule.weekly")}
        </option>
        <option value="daily" disabled={!canEnable}>
          {t("schedule.daily")}
        </option>
        {value === "custom" && (
          <option value="custom" disabled>
            {t("schedule.custom")}
          </option>
        )}
      </select>
    </li>
  );
}
