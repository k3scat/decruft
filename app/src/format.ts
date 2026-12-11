import type { I18n } from "./i18n";
import type { ModuleInfo, ScanState, Space } from "./types";

/** Text with paths, registry keys or quoted names is shown in monospace. */
export const isCode = (text: string) => /[\\`]/.test(text);

export const isDate = (text: string) => /^\d{4}-\d\d-\d\d(T[\d:.]+(Z|[+-]\d\d:\d\d))?$/i.test(text);

/** The catalogue's title of a rule, or else the core's English one; `Named` also marks that as English. */
export const ruleTitle = ({ lookup }: I18n, { rule, title }: { rule: string; title: string }) =>
  lookup(`rule.${rule}`) ?? title;

export const moduleTitle = ({ lookup }: I18n, { id, title }: Pick<ModuleInfo, "id" | "title">) =>
  lookup(`module.${id}.title`) ?? title;

export function scanStatus({ t, time }: I18n, { findings, error, scanning, scannedAt }: ScanState, things: number) {
  if (scanning) return t("status.scanning");
  if (error) return t("status.failed");
  if (!findings || !scannedAt) return t("status.notScanned");
  const at = time(scannedAt);
  if (findings.length === 0) return t("status.none", { time: at });
  const found = t("count.findings", { count: findings.length });
  return things > 0
    ? t("status.foundOn", { findings: found, items: t("count.items", { count: things }), time: at })
    : t("status.found", { findings: found, time: at });
}

export const formatSpace = ({ t, bytes }: I18n, space: Space) =>
  space.unmeasured === 0
    ? bytes(space.bytes)
    : space.bytes === 0
      ? t("space.unknown")
      : t("space.atLeast", { size: bytes(space.bytes) });

export function unmeasuredNote({ t }: I18n, { bytes, unmeasured }: Space) {
  if (bytes === 0) return t("space.unmeasured");
  return unmeasured > 1 ? t("space.lowerBoundItems", { count: unmeasured }) : t("space.lowerBound");
}

/** `original_inf_name` → `original INF name`; the first letter is capitalised in CSS. */
export const humanize = (key: string) =>
  key.replace(/[_-]+/g, " ").replace(/\b(id|inf|url|guid|sid|sha\d*)\b/gi, (word) => word.toUpperCase());
