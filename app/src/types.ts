export const SEVERITIES = ["high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

/** Mirrors `decruft_core::ModuleInfo`. */
export interface ModuleInfo {
  id: string;
  title: string;
  description: string;
}

/** Mirrors `decruft_core::Finding`. New modules, rules and evidence fields may appear at any time. */
export interface Finding {
  module: string;
  rule: string;
  severity: Severity;
  title: string;
  subject: string;
  /** Identifies the thing within its module; empty when the finding is not about a specific thing. */
  subject_id: string;
  detail: string;
  reclaimable_bytes?: number;
  /** Absent when Decruft does not offer to remove the subject. */
  remediation?: Remediation;
  evidence: unknown;
  /** Set when the ignore list names the finding, which is still shown, counted and removable. */
  ignored?: Ignored;
}

/** Mirrors `decruft_core::review::ignore::Ignored`. */
export interface Ignored {
  reason: string;
  added: string;
}

/** The longest reason the ignore list accepts, in characters, as in the core. */
export const MAX_REASON = 500;

export interface Remediation {
  summary: string;
  requires_elevation: boolean;
  /** Decruft can carry the removal out: directly, or with administrator rights when `requires_elevation`. */
  available: boolean;
  reversible: boolean;
}

/** Mirrors `decruft_core::remediate::Plan`. */
export interface Plan {
  module: string;
  subject: string;
  subject_id: string;
  summary: string;
  steps: string[];
  reclaimable_bytes: number | null;
  requires_elevation: boolean;
  /** The finding's `remediation.available`. */
  available: boolean;
  reversible: boolean;
}

/** Mirrors `decruft_core::remediate::Outcome`. */
export interface Outcome {
  id: string;
  summary: string;
  freed_bytes: number | null;
  reversible: boolean;
  /** Items that could not be removed; everything else was. */
  errors: string[];
}

/** A subject's plan, or why it cannot be removed now, as `plan_many` answers for each subject asked. */
export type Planned = { Ok: Plan } | { Err: string };

/** Mirrors `decruft_helper::protocol::Item`: what happened to one subject of a batch removal. */
export type Item =
  | { status: "removed"; record: string; freed_bytes: number | null; reversible: boolean; errors: number }
  | { status: "skipped"; reason: string; message: string }
  | { status: "failed"; record: string | null; message: string }
  | { status: "not_attempted"; declined: boolean };

/** The subject Decruft can remove now, of findings that can be selected for removal together. */
export const isRemovable = (finding: Finding) => finding.subject_id !== "" && finding.remediation?.available === true;

/** Mirrors `decruft_core::remediate::Record`. */
export interface HistoryRecord {
  id: string;
  time: string;
  module: string;
  subject: string;
  subject_id: string;
  summary: string;
  freed_bytes: number | null;
  reversible: boolean;
  undone: boolean;
  errors: string[];
}

export interface ScanState {
  findings: Finding[] | null;
  error: string | null;
  /** Why the ignore list could not be read; no finding is then labelled ignored. */
  ignoreError: string | null;
  scanning: boolean;
  scannedAt: Date | null;
}

export const NOT_SCANNED: ScanState = { findings: null, error: null, ignoreError: null, scanning: false, scannedAt: null };

/** Mirrors `decruft_core::review::FindingId`. */
export interface FindingId {
  module: string;
  rule: string;
  subject_id: string;
}

export const sameFinding = (a: FindingId, b: FindingId) =>
  a.module === b.module && a.rule === b.rule && a.subject_id === b.subject_id;

/** Ignored findings by severity; severities with none are left out, as in `decruft_core::review::Counts`. */
export type IgnoredCounts = Partial<Record<Severity, number>>;

/** Mirrors `decruft_core::review::Counts`. */
interface Counts {
  total: number;
  ignored: IgnoredCounts;
}

/** Mirrors `decruft_core::review::baseline::Baseline`. */
export interface Baseline {
  taken: string;
  modules: string[];
  findings: (FindingId & { severity: Severity; title: string; subject: string })[];
}

/** Mirrors `decruft_core::review::baseline::Change`. */
export interface Change extends FindingId {
  severity: Severity;
  baseline_severity?: Severity;
  title: string;
  subject: string;
  ignored?: Ignored;
}

/** Mirrors `decruft_core::review::baseline::Diff`. */
export interface Diff {
  baseline_taken: string;
  compared: string[];
  new: Change[];
  resolved: Change[];
  severity_changed: Change[];
  unchanged: Counts;
  unknown: { module: string; error: string; baseline_findings: number }[];
  not_covered: string[];
}

/** Mirrors `decruft_core::review::check::LastCheck`. */
export interface LastCheck {
  checked: string;
  outcome:
    | { kind: "no_baseline" | "nothing_new" }
    | { kind: "changed"; count: number; highest: Severity }
    | { kind: "failed"; error: string };
  not_compared?: string[];
  notify_error?: string;
}

export type Frequency = "daily" | "weekly";

/** Mirrors `Schedule` in src-tauri/src/main.rs. */
export interface Schedule {
  task: {
    /** `null` for an interval set outside Decruft. */
    frequency: Frequency | null;
    enabled: boolean;
    program: string;
    elsewhere: boolean;
    writable: boolean;
    changed: boolean;
  } | null;
  last: LastCheck | null;
  last_error: string | null;
}

/** Evidence of certificate rules, mirroring `decruft_core::certs::RootCert`. It may gain fields. */
export interface RootCert {
  subject: string;
  sha1: string;
  sha256: string;
  location: "local_machine" | "current_user";
  origin: "registry" | "third_party" | "group_policy" | "enterprise" | "smart_card" | "flight";
  not_before: string;
  not_after: string;
  key_algorithm: string;
  key_bits: number;
  has_private_key: boolean;
  disabled_since: string | null;
}

export const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** A scanner sets `needs_elevation` in the evidence when it could not measure everything unelevated. */
export const needsElevation = (evidence: unknown) => isRecord(evidence) && evidence.needs_elevation === true;

export function isRootCert(value: unknown): value is RootCert {
  return typeof value === "object" && value !== null && "sha256" in value && "subject" in value;
}

/** Findings about one thing, worst first. Findings without a subject id stand alone. */
export interface Group {
  key: string;
  cert: RootCert | null;
  findings: Finding[];
}

const rank = (f: Finding) => SEVERITIES.indexOf(f.severity);

export function groupBySubject(findings: Finding[]): Group[] {
  const groups = new Map<string, Group>();
  [...findings]
    .sort((a, b) => rank(a) - rank(b))
    .forEach((finding, i) => {
      const key = finding.subject_id || `${finding.rule}#${i}`;
      const cert = isRootCert(finding.evidence) ? finding.evidence : null;
      const group = groups.get(key) ?? { key, cert, findings: [] };
      group.findings.push(finding);
      groups.set(key, group);
    });
  return [...groups.values()];
}

/** Disk space; `unmeasured` things are larger than counted because measuring them needs administrator rights. */
export interface Space {
  bytes: number;
  unmeasured: number;
}

export const addSpace = (a: Space, b: Space): Space => ({ bytes: a.bytes + b.bytes, unmeasured: a.unmeasured + b.unmeasured });

/** Space freed by removing these things, each counted once; undefined when none reports any. */
export function reclaimable(groups: Group[]): Space | undefined {
  const spaces = groups.flatMap(({ findings }) => {
    const bytes = findings.find((f) => f.reclaimable_bytes != null)?.reclaimable_bytes;
    return bytes === undefined ? [] : [{ bytes, unmeasured: findings.some((f) => needsElevation(f.evidence)) ? 1 : 0 }];
  });
  return spaces.length > 0 ? spaces.reduce(addSpace) : undefined;
}

/** The ignored ones among findings or changes, by severity. */
export function ignoredCounts(items: { severity: Severity; ignored?: Ignored }[]): IgnoredCounts {
  return Object.fromEntries(
    SEVERITIES.map((s) => [s, items.filter((f) => f.ignored && f.severity === s).length]).filter(([, n]) => n),
  );
}

export function summarize(findings: Finding[]) {
  const groups = groupBySubject(findings);
  const counts = Object.fromEntries(
    SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]),
  ) as Record<Severity, number>;
  return {
    /** Every finding by severity, ignored ones included. */
    counts,
    ignored: ignoredCounts(findings),
    things: groups.filter((g) => g.findings[0].subject_id).length,
    space: reclaimable(groups),
  };
}

/**
 * Things that look the same to an admin (same subject, rules and worst severity, and for certificates the
 * same store) collapse into one row. Rows are ordered by worst severity, then by reclaimable space.
 */
export function stackSimilar(groups: Group[]): Group[][] {
  const stacks = new Map<string, Group[]>();
  for (const group of groups) {
    const { cert, findings } = group;
    const [worst] = findings;
    const key = worst.subject_id
      ? JSON.stringify([worst.subject, worst.severity, cert?.location, cert?.origin, ...findings.map((f) => f.rule).sort()])
      : group.key;
    const stack = stacks.get(key) ?? [];
    stack.push(group);
    stacks.set(key, stack);
  }
  const size = (stack: Group[]) => reclaimable(stack)?.bytes ?? -1;
  return [...stacks.values()].sort((a, b) => rank(a[0].findings[0]) - rank(b[0].findings[0]) || size(b) - size(a));
}

/** The fewest things of one rule that only inform for their rows to be gathered, as in the CLI's text output. */
export const GATHER_AT = 10;

/** Rows of one rule whose findings are all Info with no removal offered. */
export interface Gathered {
  rule: string;
  rows: Group[][];
}

/**
 * Rows whose findings are all Info with no removal offered, gathered under a rule that at least `GATHER_AT`
 * things of such rows have, in place of the first of them; a row with several such rules goes under the first.
 * Other rows stay as they are.
 */
export function gather(rows: Group[][]): (Group[] | Gathered)[] {
  const informs = (row: Group[]) => row.every(({ findings }) => findings.every((f) => f.severity === "info" && !f.remediation));
  // A row stacks things with the same rules.
  const rulesOf = (row: Group[]) => (informs(row) ? [...new Set(row[0].findings.map((f) => f.rule))] : []);
  const counts = new Map<string, number>();
  for (const row of rows) for (const rule of rulesOf(row)) counts.set(rule, (counts.get(rule) ?? 0) + row.length);
  const gathered = new Map<string, Gathered>();
  return rows.flatMap((row): (Group[] | Gathered)[] => {
    const rule = rulesOf(row).find((rule) => counts.get(rule)! >= GATHER_AT);
    if (!rule) return [row];
    const known = gathered.get(rule);
    if (known) {
      known.rows.push(row);
      return [];
    }
    const group = { rule, rows: [row] };
    gathered.set(rule, group);
    return [group];
  });
}

/** Mirrors `decruft_helper::protocol::MAX_BATCH`: the most subjects one administrator approval covers. */
export const MAX_BATCH = 64;
