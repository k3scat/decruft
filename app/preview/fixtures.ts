// Builds fixtures/fixtures.json from read-only scans of the machine it runs on, plus a made-up ignore list,
// history, baseline and comparison. The output names that machine and its user, so it stays out of git.
import { $ } from "bun";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  type Baseline,
  type Change,
  type Diff,
  type Finding,
  type FindingId,
  type HistoryRecord,
  ignoredCounts,
  type ModuleInfo,
  type Plan,
  type Remediation,
  type Severity,
} from "../src/types";

const exe = fileURLToPath(new URL("../../target/debug/decruft.exe", import.meta.url));
if (!existsSync(exe)) throw new Error(`${exe} is missing: build it with \`cargo build -p decruft\``);
const decruft = (...args: string[]) => $`${exe} ${args}`.text();
const lines = (text: string) => text.split(/\r?\n/);

const modules: ModuleInfo[] = [];
const listed = lines(await decruft("modules")).filter(Boolean);
for (let i = 0; i < listed.length; i += 2) {
  const [, id, title] = listed[i].match(/^(\S+)\s+(.+)$/)!;
  modules.push({ id, title, description: listed[i + 1].trim() });
}

const scans: Record<string, Finding[]> = {};
for (const { id } of modules) {
  // The preview's own ignore list replaces whatever the real one labelled.
  scans[id] = (JSON.parse(await decruft("scan", id, "--json")) as Finding[]).map((f) => ({ ...f, ignored: undefined }));
}
const all = () => Object.values(scans).flat();

const key = (f: FindingId) => `${f.module}\n${f.rule}\n${f.subject_id}`;
const ago = (days: number) => new Date(Date.now() - days * 86_400_000);

const IGNORE: [string, Severity, string][] = [
  ["certs", "high", "Local development CA for testing HTTPS sites; its key stays on this PC."],
  ["certs", "info", "Kept to verify old signed installers in the archive."],
  ["leftovers", "low", "Belongs to a portable tool on the USB drive."],
  ["drivers", "info", "Fallback driver for the docking station."],
  ["privilege", "medium", "Single-user machine; checked with IT."],
  ["junk", "low", "Needed offline; cleared by hand each quarter."],
];
const ignore = IGNORE.flatMap(([module, severity, reason], i) => {
  const finding = scans[module]?.findLast((f) => f.severity === severity && f.subject_id);
  if (!finding) return [];
  const { rule, subject_id } = finding;
  return [{ module, rule, subject_id, reason, added: ago(3 + i * 5).toISOString() }];
});
const ignored = new Map(ignore.map(({ reason, added, ...id }) => [key(id), { reason, added }]));

const removable = (test: (r: Remediation) => boolean) =>
  all().find((f) => f.remediation && test(f.remediation) && !ignored.has(key(f)));

async function plan(f: Finding): Promise<Plan> {
  const out = lines(await decruft("plan", f.module, f.subject_id));
  const at = out.findIndex((line) => line.startsWith("Plan: "));
  const steps: string[] = [];
  for (const line of out.slice(at + 1)) {
    if (!line.startsWith("  ")) break;
    steps.push(line.slice(2));
  }
  const { requires_elevation, available, reversible } = f.remediation!;
  return {
    module: f.module,
    subject: f.subject,
    subject_id: f.subject_id,
    summary: out[at].slice("Plan: ".length),
    steps,
    reclaimable_bytes: f.reclaimable_bytes ?? null,
    requires_elevation,
    available,
    reversible,
  };
}

const targets: Record<string, Finding | undefined> = {
  undoable: removable((r) => r.reversible && !r.requires_elevation),
  permanent: removable((r) => !r.reversible && !r.requires_elevation),
  admin: removable((r) => r.reversible && r.requires_elevation),
  "admin-permanent": removable((r) => !r.reversible && r.requires_elevation),
};
const plans: Record<string, Plan> = {};
for (const finding of Object.values(targets)) if (finding) plans[key(finding)] = await plan(finding);

// Few machines have an undoable removal without administrator rights; an uninstall entry under HKCU is one.
const hklm = all().find(
  (f) =>
    f.remediation?.reversible && f.subject_id.startsWith("HKLM\\SOFTWARE\\") && f !== targets.admin && !ignored.has(key(f)),
);
if (!targets.undoable && hklm) {
  const machinePlan = await plan(hklm);
  const toUser = (text: string) => text.replaceAll("HKLM\\", "HKCU\\");
  hklm.subject_id = toUser(hklm.subject_id);
  hklm.remediation!.requires_elevation = false;
  hklm.evidence = JSON.parse(toUser(JSON.stringify(hklm.evidence)));
  plans[key(hklm)] = {
    ...machinePlan,
    subject_id: hklm.subject_id,
    steps: machinePlan.steps.map(toUser).filter((step) => !step.includes("administrator rights")),
    requires_elevation: false,
  };
  targets.undoable = hklm;
}

const recordId = (time: Date) =>
  `${time.toISOString().replace(/[-:]/g, "").replace(/Z$/, "000Z")}-${crypto.randomUUID().replaceAll("-", "").slice(0, 16)}`;

function record(f: Finding | undefined, days: number, summary: string, extra: Partial<HistoryRecord> = {}): HistoryRecord[] {
  if (!f) return [];
  const time = ago(days);
  return [
    {
      id: recordId(time),
      time: time.toISOString(),
      module: f.module,
      subject: f.subject,
      subject_id: f.subject_id,
      summary,
      freed_bytes: null,
      reversible: false,
      undone: false,
      errors: [],
      ...extra,
    },
  ];
}

const junk = scans.junk ?? [];
const full = junk.find((f) => f.rule !== "junk.user-temp" && f.reclaimable_bytes);
const temp = junk.find((f) => f.rule === "junk.user-temp");
const steam = (scans.leftovers ?? []).filter((f) => f.rule === "leftover.app.steam-gone" && f !== hklm);
const userKey = (f: Finding) => `Deleted the registry key ${f.subject_id.replace("HKLM\\", "HKCU\\")} and everything in it.`;
const history = [
  ...record(full, 1, "Permanently deleted 1812 file(s) from this folder.", { freed_bytes: full?.reclaimable_bytes ?? null }),
  ...record(temp, 3, "Permanently deleted 406 file(s) from this folder.", {
    freed_bytes: 93_417_472,
    errors: [
      `${temp?.subject}\\~DF3A1C.tmp: The process cannot access the file because it is being used by another process. (os error 32)`,
      `${temp?.subject}\\setup_contoso.log: Access is denied. (os error 5)`,
    ],
  }),
  ...(steam[0] ? record(steam[0], 6, userKey(steam[0]), { reversible: true }) : []),
  ...(steam[1] ? record(steam[1], 14, userKey(steam[1]), { reversible: true, undone: true }) : []),
];
const driver = scans.drivers?.find((f) => f.rule === "driver.package.superseded");
const cert = scans.certs?.find((f) => f.remediation);
const machineHistory = [
  ...record(driver, 9, `Deleted the driver package ${driver?.subject_id} from the driver store.`, {
    freed_bytes: driver?.reclaimable_bytes ?? null,
  }),
  ...record(cert, 21, "Deleted the certificate from the local machine's trusted root store.", { reversible: true }),
];

// The baseline is this scan of every module but junk, less what is to show as new, with a few findings since
// resolved and a few severities since changed.
const compared = modules.map((m) => m.id).filter((id) => id !== "junk");
const current = compared.flatMap((id) => scans[id]).map((f) => ({ ...f, ignored: ignored.get(key(f)) }));
const isNew = new Set(
  [
    current.find((f) => f.severity === "high" && f.module === "privilege"),
    current.find((f) => f.severity === "high" && f.module === "certs" && !f.ignored),
    current.find((f) => f.rule === "leftover.firewall.program-missing"),
    current.find((f) => f.ignored),
  ].flatMap((f) => (f ? [key(f)] : [])),
);
const LOWER: Partial<Record<Severity, Severity>> = { medium: "low", low: "info", high: "medium" };
const changed = new Set(
  current
    .filter((f) => f.module === "certs" && f.rule !== "cert.root.private-key" && !isNew.has(key(f)))
    .slice(0, 2)
    .map(key),
);
const resolvedFrom = (rule: string, subject: string, subject_id: string) => {
  const like = current.find((f) => f.rule === rule);
  return like ? [{ module: like.module, rule, subject_id, severity: like.severity, title: like.title, subject }] : [];
};
const baseline: Baseline = {
  taken: ago(30).toISOString(),
  modules: compared,
  findings: [
    ...current
      .filter((f) => !isNew.has(key(f)))
      .map(({ module, rule, subject_id, severity, title, subject }) => ({
        module,
        rule,
        subject_id,
        severity: changed.has(key({ module, rule, subject_id })) ? (LOWER[severity] ?? severity) : severity,
        title,
        subject,
      })),
    ...resolvedFrom("driver.package.superseded", "Fabrikam, Inc. fabnet64.inf 2.4.1.0", "oem42.inf"),
    ...resolvedFrom(
      "leftover.firewall.program-missing",
      "C:\\Program Files\\Contoso VPN\\bin\\contosovpn.exe",
      "c:\\program files\\contoso vpn\\bin\\contosovpn.exe",
    ),
  ],
};

const before = new Map(baseline.findings.map((f) => [key(f), f]));
const now = new Map(current.map((f) => [key(f), f]));
const change = ({ module, rule, subject_id, severity, title, subject, ignored }: Change): Change => ({
  module,
  rule,
  subject_id,
  severity,
  title,
  subject,
  ignored,
});
const unchanged = current.filter((f) => before.get(key(f))?.severity === f.severity);
const diff: Diff = {
  baseline_taken: baseline.taken,
  compared,
  new: current.filter((f) => !before.has(key(f))).map(change),
  resolved: baseline.findings.filter((f) => !now.has(key(f))).map(change),
  severity_changed: current
    .filter((f) => before.has(key(f)) && before.get(key(f))!.severity !== f.severity)
    .map((f) => ({ ...change(f), baseline_severity: before.get(key(f))!.severity })),
  unchanged: { total: unchanged.length, ignored: ignoredCounts(unchanged) },
  unknown: [],
  not_covered: [],
};

const ids = Object.fromEntries(
  Object.entries(targets).flatMap(([name, f]) => (f ? [[name, { module: f.module, subject_id: f.subject_id }]] : [])),
);
const out = new URL("fixtures/fixtures.json", import.meta.url);
await Bun.write(out, JSON.stringify({ modules, scans, ignore, plans, history, machineHistory, baseline, diff, targets: ids }));
console.log(`Wrote ${fileURLToPath(out)}`);
