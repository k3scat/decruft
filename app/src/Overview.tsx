import { moduleTitle, scanStatus } from "./format";
import { Named, useI18n } from "./i18n";
import { addSpace, type ModuleInfo, NOT_SCANNED, SEVERITIES, type ScanState, summarize } from "./types";
import { Badge, IgnoredNote, ScanButton, SpaceSize } from "./ui";

interface Props {
  modules: ModuleInfo[];
  scans: Record<string, ScanState>;
  onOpen: (id: string) => void;
  onScan: (id: string) => void;
  onScanAll: () => void;
}

export default function Overview({ modules, scans, onOpen, onScan, onScanAll }: Props) {
  const i18n = useI18n();
  const { t, rich } = i18n;
  const cards = modules.map((module) => {
    const scan = scans[module.id] ?? NOT_SCANNED;
    return { module, scan, summary: summarize(scan.findings ?? []) };
  });
  const spaces = cards.flatMap((c) => c.summary.space ?? []);
  const scanned = cards.filter((c) => c.scan.findings).length;
  const scanning = cards.filter((c) => c.scan.scanning).length;
  const failed = cards.filter((c) => c.scan.error).length;
  const status = [
    t("overview.scanned", { scanned, total: modules.length }),
    scanning > 0 && t("overview.inProgress", { count: scanning }),
    failed > 0 && t("overview.failed", { count: failed }),
  ];

  return (
    <>
      <header className="header">
        <div>
          <h1>{t("nav.overview")}</h1>
          <p className="muted" role="status">
            {status.filter(Boolean).join(" · ")}
          </p>
        </div>
        <div className="header-actions">
          {spaces.length > 0 && (
            <p className="stat">
              <SpaceSize space={spaces.reduce(addSpace)} label={t("space.reclaimableTotal")} />
            </p>
          )}
          <ScanButton className="accent" scanning={scanning === modules.length} onClick={onScanAll}>
            {t("scan.all")}
          </ScanButton>
        </div>
      </header>

      <ul className="cards">
        {cards.map(({ module, scan, summary }) => (
          <li key={module.id} className="card">
            <button type="button" className="card-open" onClick={() => onOpen(module.id)}>
              <span className="card-title">
                <Named k={`module.${module.id}.title`} english={module.title} />
              </span>
              <span className="muted">
                <Named k={`module.${module.id}.description`} english={module.description} />
              </span>
              <span className="card-status">
                {scan.error ? (
                  <span className="failed">
                    {rich("overview.scanFailed", { error: <span lang="en">{scan.error}</span> })}
                  </span>
                ) : (
                  <span className="muted">{scanStatus(i18n, scan, summary.things)}</span>
                )}
                {SEVERITIES.map(
                  (s) => summary.counts[s] > 0 && <Badge key={s} severity={s} count={summary.counts[s]} />,
                )}
                <IgnoredNote ignored={summary.ignored} />
              </span>
            </button>
            <div className="card-side">
              {summary.space && <SpaceSize space={summary.space} />}
              <ScanButton
                className="subtle"
                scanning={scan.scanning}
                onClick={() => onScan(module.id)}
                target={moduleTitle(i18n, module)}
              >
                {t(scan.error ? "scan.retry" : scan.findings ? "scan.rescan" : "scan.scan")}
              </ScanButton>
            </div>
            {scan.scanning && <div className="progress" aria-hidden="true" />}
          </li>
        ))}
      </ul>
    </>
  );
}
