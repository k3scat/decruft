// Stands in for `@tauri-apps/api/core`, `@tauri-apps/api/app` and `@tauri-apps/api/event`: answers each command of
// src-tauri/src/main.rs from the fixtures; no event is ever emitted.
// Query parameters pick a state: `fail` (a failed scan and unreadable stores), `empty-history`, `no-baseline`,
// `mixed` (every third subject of a batch planned as permanent, which no module mixes today), `declined` (administrator
// approval declined for a batch), `schedule-off` (no scheduled check), `schedule-dev` (a development build's check, which
// could not notify) and `open-changes` (started from the notification).
import type {
  Baseline,
  Diff,
  Finding,
  FindingId,
  HistoryRecord,
  Ignored,
  Item,
  ModuleInfo,
  Outcome,
  Plan,
  Planned,
  Schedule,
} from "../src/types";
import fixtures from "./fixtures/fixtures.json";

const data = fixtures as unknown as {
  modules: ModuleInfo[];
  scans: Record<string, Finding[]>;
  ignore: (FindingId & Ignored)[];
  plans: Record<string, Plan>;
  history: HistoryRecord[];
  machineHistory: HistoryRecord[];
  baseline: Baseline;
  diff: Diff;
};

const params = new URLSearchParams(location.search);
const fail = params.has("fail");
const key = (id: FindingId) => `${id.module}\n${id.rule}\n${id.subject_id}`;
const ignored = new Map(data.ignore.map(({ reason, added, ...id }) => [key(id), { reason, added }]));
const ignoreError = fail
  ? "C:\\Users\\you\\AppData\\Local\\Decruft\\ignore.json: expected value at line 1 column 1"
  : null;

type Args = Record<string, string> & { subjectIds?: string[] };

const dev = params.has("schedule-dev");
let schedule: Schedule = {
  task: params.has("schedule-off")
    ? null
    : {
        frequency: "weekly",
        enabled: true,
        program: dev
          ? "C:\\Users\\you\\src\\decruft\\target\\debug\\decruft-app.exe"
          : "C:\\Program Files\\Decruft\\decruft-app.exe",
        elsewhere: false,
        writable: dev,
        changed: false,
      },
  last: params.has("schedule-off")
    ? null
    : {
        checked: "2026-12-08T09:30:00Z",
        outcome: { kind: "changed", count: 2, highest: "high" },
        ...(dev && {
          not_compared: ["drivers"],
          notify_error: "notifications are turned off for Decruft in Windows settings",
        }),
      },
  last_error: null,
};
let openChanges = params.has("open-changes");

const commands: Record<string, (args: Args) => unknown> = {
  modules: () => data.modules,
  scan: ({ module }) => {
    if (fail && module === "privilege") throw "Access is denied. (os error 5)";
    const findings = data.scans[module].map((f) => ({ ...f, ignored: ignoreError ? undefined : ignored.get(key(f)) }));
    return [findings, ignoreError];
  },
  plan: ({ module, subjectId }) => {
    const plan = Object.values(data.plans).find((p) => p.module === module && p.subject_id === subjectId);
    if (!plan) throw `\`${subjectId}\` no longer applies: a fresh ${module} scan does not report it`;
    return plan;
  },
  apply: (args): Outcome => {
    const plan = commands.plan(args) as Plan;
    return { id: "preview", summary: plan.summary, freed_bytes: plan.reclaimable_bytes, reversible: plan.reversible, errors: [] };
  },
  plan_many: ({ module, subjectIds = [] }): [Planned[], number] => {
    const plans = subjectIds.map((id, i): Planned => {
      const f = data.scans[module].find((f) => f.subject_id === id && f.remediation);
      if (!f) return { Err: `\`${id}\` no longer applies: a fresh ${module} scan does not report it` };
      const { summary, requires_elevation, available, reversible } = f.remediation!;
      return {
        Ok: {
          module,
          subject: f.subject,
          subject_id: id,
          summary,
          steps: [],
          reclaimable_bytes: f.reclaimable_bytes ?? null,
          requires_elevation,
          available,
          reversible: reversible && !(params.has("mixed") && i % 3 === 2),
        },
      };
    });
    const elevated = plans.filter((p) => "Ok" in p && p.Ok.requires_elevation && p.Ok.available).length;
    return [plans, Math.ceil(elevated / 64)];
  },
  // Of the subjects that need administrator rights, the first fails and the second is gone by then.
  apply_many: (args): Item[] => {
    let elevated = 0;
    return (commands.plan_many(args) as [Planned[], number])[0].map((p): Item => {
      if ("Err" in p) return { status: "skipped", reason: "not_applicable", message: p.Err };
      const { subject_id, requires_elevation, reversible, reclaimable_bytes } = p.Ok;
      if (requires_elevation) {
        if (params.has("declined")) return { status: "not_attempted", declined: true };
        elevated++;
        if (elevated === 1) {
          return { status: "failed", record: "preview-1", message: "Access is denied. (os error 5)" };
        }
        if (elevated === 2) {
          return {
            status: "skipped",
            reason: "not_applicable",
            message: `\`${subject_id}\` no longer applies: a fresh scan does not report it`,
          };
        }
      }
      return { status: "removed", record: "preview", freed_bytes: reclaimable_bytes, reversible, errors: 0 };
    });
  },
  history: () => {
    if (fail) throw "C:\\Users\\you\\AppData\\Local\\Decruft\\history\\x.json: missing field `time`";
    return params.has("empty-history") ? [] : data.history;
  },
  history_elevated: () => [data.machineHistory, 0],
  undo: () => true,
  ignore_add: ({ module, rule, subjectId, reason }) => {
    const entry = { reason, added: new Date().toISOString() };
    ignored.set(key({ module, rule, subject_id: subjectId }), entry);
    return entry;
  },
  ignore_remove: ({ module, rule, subjectId }) => {
    ignored.delete(key({ module, rule, subject_id: subjectId }));
    return null;
  },
  baseline_show: () => (params.has("no-baseline") ? null : data.baseline),
  baseline_save: () => ({ ...data.baseline, taken: new Date().toISOString() }),
  diff: () => [data.diff, ignoreError],
  schedule_show: () => schedule,
  schedule_set: ({ frequency }) => {
    const program = "C:\\Program Files\\Decruft\\decruft-app.exe";
    const task = { frequency, enabled: true, program, elsewhere: false, writable: false, changed: false };
    schedule = { ...schedule, task: frequency ? (task as Schedule["task"]) : null };
    return schedule;
  },
  open_changes: () => {
    const open = openChanges;
    openChanges = false;
    return open;
  },
};

export const getVersion = async () => "0.0.0-preview";
export const listen = async () => () => {};

export async function invoke<T>(command: string, args: Args = {}): Promise<T> {
  const run = commands[command];
  if (!run) throw `preview: no mock for the command ${command}`;
  return run(args) as T;
}
