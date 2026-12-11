import { useCallback, useId, useMemo, useState } from "react";
import FindingRow, { type FindingActions, GatheredRow, removableIds, type Selection } from "./FindingRow";
import { ruleTitle, scanStatus } from "./format";
import { type I18n, Named, useI18n } from "./i18n";
import {
  type Finding,
  type Group,
  gather,
  groupBySubject,
  isRemovable,
  type ModuleInfo,
  reclaimable,
  SEVERITIES,
  type ScanState,
  type Severity,
  stackSimilar,
  summarize,
} from "./types";
import { Chevron, hasIgnored, IgnoredNote, ScanButton, SpaceSize } from "./ui";

function SelectionBar({ groups, onClear, onRemove }: { groups: Group[]; onClear: () => void; onRemove: () => void }) {
  const { t } = useI18n();
  const space = reclaimable(groups);
  return (
    <section className="selection-bar" aria-label={t("batch.selection")}>
      <p role="status">
        {t("batch.selected", { count: groups.length })}
        {space && (
          <>
            {" · "}
            <SpaceSize space={space} />
          </>
        )}
      </p>
      <button type="button" className="button subtle" onClick={onClear}>
        {t("batch.clear")}
      </button>
      <button type="button" className="button" onClick={onRemove}>
        {t("batch.removeSelected")}
      </button>
    </section>
  );
}

const strings = (value: unknown): string[] =>
  typeof value === "string"
    ? [value]
    : typeof value === "object" && value !== null
      ? Object.values(value).flatMap(strings)
      : [];

function matches(i18n: I18n, finding: Finding, query: string): boolean {
  if (!query) return true;
  const text = query.toLowerCase();
  // Thumbprints are often pasted with spaces or colons, as certutil and the MMC display them.
  const compact = text.replace(/[\s:]/g, "");
  const fields = [finding.subject, finding.subject_id, ruleTitle(i18n, finding), finding.title, ...strings(finding.evidence)];
  return fields.some((s) => {
    const value = s.toLowerCase();
    return value.includes(text) || (compact !== "" && value.includes(compact));
  });
}

interface Props {
  module: ModuleInfo;
  scan: ScanState;
  onScan: () => void;
  actions: FindingActions;
}

const stacks = (findings: Finding[]) => stackSimilar(groupBySubject(findings));

export default function ModuleView({ module, scan, onScan, actions }: Props) {
  const i18n = useI18n();
  const { t, rich } = i18n;
  const [filter, setFilter] = useState<Severity | null>(null);
  const [query, setQuery] = useState("");
  const [showIgnored, setShowIgnored] = useState(false);
  const ignoredId = useId();
  const { findings, error, scanning } = scan;

  const summary = useMemo(() => summarize(findings ?? []), [findings]);
  const { rows, listed, ignored } = useMemo(() => {
    const shown = (findings ?? []).filter((f) => (!filter || f.severity === filter) && matches(i18n, f, query.trim()));
    const ignored = shown.filter((f) => f.ignored);
    const rows = stacks(shown.filter((f) => !f.ignored));
    // A search shows every row it matches.
    const listed = query.trim() ? rows : gather(rows);
    return { rows, listed, ignored: { count: ignored.length, rows: stacks(ignored) } };
  }, [findings, filter, query, i18n]);

  const [selected, setSelected] = useState<ReadonlySet<string>>(() => new Set());
  const toggle = useCallback(
    (ids: string[], on: boolean) =>
      setSelected((selected) => {
        const next = new Set(selected);
        for (const id of ids) if (on) next.add(id);
        else next.delete(id);
        return next;
      }),
    [],
  );
  const selection: Selection = useMemo(() => ({ selected, toggle }), [selected, toggle]);
  const selectable = useMemo(() => (findings ?? []).some(isRemovable), [findings]);
  // What a rescan no longer reports as removable drops out of the selection.
  const chosen = useMemo(
    () => groupBySubject((findings ?? []).filter(isRemovable)).filter((g) => selected.has(g.key)),
    [findings, selected],
  );
  const inView = rows.flatMap(removableIds);
  const unselected = inView.filter((id) => !selected.has(id));

  return (
    <>
      <header className="header">
        <div>
          <h1>
            <Named k={`module.${module.id}.title`} english={module.title} />
          </h1>
          <p className="muted">
            <Named k={`module.${module.id}.description`} english={module.description} />
          </p>
          <p className="muted" role="status">
            {scanStatus(i18n, scan, summary.things)}
            {hasIgnored(summary.ignored) && (
              <>
                {" · "}
                <IgnoredNote ignored={summary.ignored} />
              </>
            )}
          </p>
        </div>
        <div className="header-actions">
          {summary.space && (
            <p className="stat">
              <SpaceSize space={summary.space} label={t("space.reclaimable")} />
            </p>
          )}
          <ScanButton scanning={scanning} onClick={onScan}>
            {t(findings || error ? "scan.rescan" : "scan.scan")}
          </ScanButton>
        </div>
      </header>

      {findings && findings.length > 0 && (
        <div className="toolbar">
          <div className="filters" role="group" aria-label={t("module.filter")}>
            {SEVERITIES.map((severity) => (
              <button
                key={severity}
                type="button"
                className="button filter"
                data-severity={severity}
                aria-pressed={filter === severity}
                disabled={summary.counts[severity] === 0 && filter !== severity}
                onClick={() => setFilter(filter === severity ? null : severity)}
              >
                {rich("severity.count", {
                  count: <span className="count">{i18n.number(summary.counts[severity])}</span>,
                  severity: t(`severity.${severity}`),
                })}
                {summary.ignored[severity] ? (
                  <span className="muted">{t("module.filterIgnored", { count: summary.ignored[severity] })}</span>
                ) : null}
              </button>
            ))}
          </div>
          <div className="toolbar-end">
            {unselected.length > 0 && (
              <button type="button" className="button subtle" onClick={() => toggle(unselected, true)}>
                {t("batch.selectAll")}
              </button>
            )}
            <input
              type="search"
              className="search"
              placeholder={t("module.search")}
              aria-label={t("module.searchLabel")}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
        </div>
      )}

      {chosen.length > 0 && (
        <SelectionBar
          groups={chosen}
          onClear={() => setSelected(new Set())}
          onRemove={() => actions.onRemoveMany(chosen.map((g) => g.findings[0]))}
        />
      )}

      <div className="results">
        {scanning && <div className="progress" aria-hidden="true" />}
        {error && (
          <div className="notice error" role="alert">
            <strong>{t("module.failed")}</strong>
            <p lang="en">{error}</p>
          </div>
        )}
        {!findings && !error && !scanning && (
          <div className="notice">
            <strong>{t("module.notScanned")}</strong>
            <p>{t("module.notScannedDetail")}</p>
          </div>
        )}
        {!findings && scanning && <p className="placeholder">{t("status.scanning")}</p>}
        {findings?.length === 0 && (
          <div className="notice">
            <strong>{t("module.none")}</strong>
            <p>{t("module.noneDetail")}</p>
          </div>
        )}
        {findings && findings.length > 0 && rows.length === 0 && ignored.count === 0 && (
          <div className="notice">
            <strong>{t("module.noMatch")}</strong>
            <p>{t("module.noMatchDetail")}</p>
            <button
              type="button"
              className="button"
              onClick={() => {
                setFilter(null);
                setQuery("");
              }}
            >
              {t("module.showAll")}
            </button>
          </div>
        )}
        {rows.length > 0 && (
          <ul className={selectable ? "groups selectable" : "groups"}>
            {listed.map((row) =>
              Array.isArray(row) ? (
                <FindingRow key={row[0].key} stack={row} actions={actions} selection={selectable ? selection : undefined} />
              ) : (
                <GatheredRow key={`rule:${row.rule}`} gathered={row} actions={actions} />
              ),
            )}
          </ul>
        )}
        {ignored.count > 0 && (
          <section className="ignored">
            <h2>
              <button
                type="button"
                className="section-toggle"
                aria-expanded={showIgnored}
                aria-controls={ignoredId}
                onClick={() => setShowIgnored(!showIgnored)}
              >
                {t("module.ignored", { count: ignored.count })}
                <Chevron />
              </button>
            </h2>
            <div id={ignoredId} className="results" hidden={!showIgnored}>
              <p className="muted">{t("module.ignoredDetail")}</p>
              <ul className={selectable ? "groups selectable" : "groups"}>
                {ignored.rows.map((stack) => (
                  <FindingRow
                    key={stack[0].key}
                    stack={stack}
                    actions={actions}
                    selection={selectable ? selection : undefined}
                  />
                ))}
              </ul>
            </div>
          </section>
        )}
      </div>
    </>
  );
}
