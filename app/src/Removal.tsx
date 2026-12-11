import { invoke } from "@tauri-apps/api/core";
import { useEffect, useRef, useState } from "react";
import { isCode } from "./format";
import { Named, useI18n } from "./i18n";
import { type Finding, type Item, MAX_BATCH, type Outcome, type Plan, type Planned } from "./types";
import { Modal, ShieldIcon } from "./ui";

/** What removing a group's subject involves, offered only where Decruft can carry it out. */
export function RemoveAction({ findings, onRemove }: { findings: Finding[]; onRemove: (finding: Finding) => void }) {
  const { t, rich } = useI18n();
  const finding = findings.find((f) => f.remediation);
  if (!finding?.remediation) return null;
  const { summary, available } = finding.remediation;
  if (!available) {
    return (
      <>
        <p className="muted">{t("removal.unavailable")}</p>
        <p className="muted">{rich("removal.summary", { summary: <span lang="en">{summary}</span> })}</p>
      </>
    );
  }
  return (
    <>
      <p lang="en">{summary}</p>
      <button type="button" className="button" onClick={() => onRemove(finding)}>
        {t("removal.remove")}
        <span className="sr-only"> {finding.subject}</span>
      </button>
    </>
  );
}

type Stage = { kind: "confirm"; declined?: boolean } | { kind: "applying" } | { kind: "done"; outcome: Outcome } | { kind: "failed"; error: string };

const TITLES = {
  applying: "removal.applying",
  done: "removal.done",
  failed: "removal.failed",
} as const;

interface DialogProps {
  finding: Finding;
  onClose: () => void;
  /** Called once a removal was attempted, whatever its result, unless administrator approval was declined. */
  onApplied: (module: string, elevated: boolean) => void;
}

export function RemoveDialog({ finding, onClose, onApplied }: DialogProps) {
  const { t } = useI18n();
  const [plan, setPlan] = useState<Plan | null>(null);
  const [planError, setPlanError] = useState<string | null>(null);
  const [stage, setStage] = useState<Stage>({ kind: "confirm" });
  const focusRef = useRef<HTMLButtonElement>(null);
  const statusRef = useRef<HTMLParagraphElement>(null);
  const { module, subject_id: subjectId } = finding;

  useEffect(() => {
    invoke<Plan>("plan", { module, subjectId }).then(setPlan, (e) => setPlanError(String(e)));
  }, [module, subjectId]);

  useEffect(() => (stage.kind === "applying" ? statusRef : focusRef).current?.focus(), [stage.kind]);

  const elevated = plan?.requires_elevation ?? false;
  const apply = async () => {
    setStage({ kind: "applying" });
    try {
      const outcome = await invoke<Outcome | null>("apply", { module, subjectId });
      if (!outcome) {
        setStage({ kind: "confirm", declined: true });
        return;
      }
      setStage({ kind: "done", outcome });
    } catch (e) {
      setStage({ kind: "failed", error: String(e) });
    }
    onApplied(module, elevated);
  };

  const reversible = plan?.reversible ?? finding.remediation?.reversible ?? false;
  const partial = stage.kind === "done" && stage.outcome.errors.length > 0;
  const title = t(
    stage.kind === "confirm"
      ? reversible
        ? "removal.confirmUndoable"
        : "removal.confirmPermanent"
      : partial
        ? "removal.partial"
        : TITLES[stage.kind],
  );

  return (
    <Modal title={title} busy={stage.kind === "applying"} onClose={onClose}>
      <div className="dialog-body">
        <div>
          <p className={isCode(finding.subject) ? "dialog-subject mono" : "dialog-subject"}>{finding.subject}</p>
          <p className="muted">
            <Named k={`rule.${finding.rule}`} english={finding.title} />
          </p>
        </div>
        {stage.kind === "confirm" && stage.declined && (
          <div className="notice" role="status">
            <strong>{t("approval.declined")}</strong>
            <p>{t("approval.nothingChanged")}</p>
          </div>
        )}
        {stage.kind === "confirm" && <Confirm plan={plan} error={planError} />}
        {stage.kind === "applying" && (
          <>
            <div className="progress" aria-hidden="true" />
            <p ref={statusRef} role="status" tabIndex={-1}>
              {t(elevated ? "removal.waitingApproval" : "removal.removing")}
            </p>
          </>
        )}
        {stage.kind === "done" && <Result outcome={stage.outcome} elevated={elevated} />}
        {stage.kind === "failed" && (
          <div className="notice error" role="alert">
            <strong>{t("removal.incomplete")}</strong>
            <p lang="en">{stage.error}</p>
          </div>
        )}
      </div>
      {stage.kind !== "applying" && (
        <div className="dialog-actions">
          {stage.kind === "confirm" && plan?.available !== false && (
            <button type="button" className={reversible ? "button accent" : "button danger"} disabled={!plan} onClick={apply}>
              {elevated && <ShieldIcon />}
              {t(reversible ? "removal.buttonUndoable" : "removal.buttonPermanent")}
            </button>
          )}
          <button ref={focusRef} type="button" className="button" onClick={onClose}>
            {t(stage.kind === "confirm" ? "action.cancel" : "action.close")}
          </button>
        </div>
      )}
    </Modal>
  );
}

function Confirm({ plan, error }: { plan: Plan | null; error: string | null }) {
  const { t, rich, bytes } = useI18n();
  if (error) {
    return (
      <div className="notice error" role="alert">
        <strong>{t("removal.planError")}</strong>
        <p lang="en">{error}</p>
        <p>{t("removal.rescan")}</p>
      </div>
    );
  }
  if (!plan) {
    return (
      <>
        <div className="progress" aria-hidden="true" />
        <p role="status">{t("removal.checking")}</p>
      </>
    );
  }
  return (
    <>
      {!plan.available ? (
        <p className="callout">{t("removal.notAvailable")}</p>
      ) : (
        <div className={plan.reversible ? "callout" : "callout warning"}>
          {plan.reversible ? (
            <p>
              {rich(plan.requires_elevation ? "removal.undoableElevated" : "removal.undoable", {
                lead: <strong>{t("removal.undoableLead")}</strong>,
              })}
            </p>
          ) : (
            <p>{rich("removal.permanent", { lead: <strong>{t("removal.permanentLead")}</strong> })}</p>
          )}
          {plan.requires_elevation && <p>{t("approval.prompt")}</p>}
        </div>
      )}
      <section>
        <h3>{t("removal.steps")}</h3>
        {/* Focusable so a long list can be scrolled from the keyboard. */}
        <ol className="steps" tabIndex={0} aria-label={t("removal.stepsLabel")}>
          {plan.steps.map((step, i) => (
            <li key={i} lang="en">
              {step.split(/`([^`]+)`/).map((part, j) => (j % 2 ? <code key={j}>{part}</code> : part))}
            </li>
          ))}
        </ol>
      </section>
      {plan.reclaimable_bytes != null && (
        <p>{rich("removal.reclaimable", { size: <strong>{bytes(plan.reclaimable_bytes)}</strong> })}</p>
      )}
    </>
  );
}

function Result({ outcome, elevated }: { outcome: Outcome; elevated: boolean }) {
  const { t, rich, bytes } = useI18n();
  return (
    <>
      {outcome.freed_bytes != null && (
        <p>{rich("removal.freed", { size: <strong>{bytes(outcome.freed_bytes)}</strong> })}</p>
      )}
      {outcome.errors.length === 0 ? (
        <p>{t("removal.complete")}</p>
      ) : (
        <section>
          <h3>{t("removal.leftInPlace")}</h3>
          <p className="muted">{t("removal.leftInPlaceDetail")}</p>
          <ul className="steps" tabIndex={0} aria-label={t("removal.leftInPlaceLabel")}>
            {outcome.errors.map((error, i) => (
              <li key={i} className={isCode(error) ? "mono" : undefined} lang="en">
                {error}
              </li>
            ))}
          </ul>
        </section>
      )}
      {outcome.reversible && (
        <p>
          {elevated
            ? t("removal.undoFromHistoryElevated", { button: t("history.showMachine") })
            : t("removal.undoFromHistory")}
        </p>
      )}
    </>
  );
}

type ManyStage =
  | { kind: "confirm"; declined?: boolean }
  | { kind: "applying" }
  | { kind: "done"; items: Item[] }
  | { kind: "failed"; error: string };

/** The plans of the subjects that can be removed, and the subjects that will be skipped with why. */
interface Batch {
  plans: Plan[];
  skipped: { id: string; why: string }[];
  prompts: number;
}

interface ManyProps {
  /** One removable finding per subject, all of one module. */
  findings: Finding[];
  onClose: () => void;
  /** Called once removals were attempted, whatever their result, unless administrator approval was declined for all. */
  onApplied: (module: string, elevated: boolean) => void;
}

export function RemoveManyDialog({ findings, onClose, onApplied }: ManyProps) {
  const { t } = useI18n();
  // Fixed while the dialog is open, whatever happens to the selection behind it.
  const [{ module, subjectIds }] = useState(() => ({
    module: findings[0].module,
    subjectIds: findings.map((f) => f.subject_id),
  }));
  const [batch, setBatch] = useState<Batch | null>(null);
  const [planError, setPlanError] = useState<string | null>(null);
  const [stage, setStage] = useState<ManyStage>({ kind: "confirm" });
  const focusRef = useRef<HTMLButtonElement>(null);
  const statusRef = useRef<HTMLParagraphElement>(null);

  useEffect(() => {
    invoke<[Planned[], number]>("plan_many", { module, subjectIds }).then(([planned, prompts]) => {
      const plans: Plan[] = [];
      const skipped: Batch["skipped"] = [];
      planned.forEach((p, i) => {
        if ("Err" in p) skipped.push({ id: subjectIds[i], why: p.Err });
        else if (!p.Ok.available) skipped.push({ id: subjectIds[i], why: t("removal.unavailable") });
        else plans.push(p.Ok);
      });
      setBatch({ plans, skipped, prompts });
    }, (e) => setPlanError(String(e)));
  }, [module, subjectIds, t]);

  useEffect(() => (stage.kind === "applying" ? statusRef : focusRef).current?.focus(), [stage.kind]);

  const plans = batch?.plans ?? [];
  const elevated = plans.some((p) => p.requires_elevation);
  const permanent = plans.some((p) => !p.reversible);
  const items = t("count.items", { count: plans.length });
  const apply = async () => {
    setStage({ kind: "applying" });
    try {
      const results = await invoke<Item[]>("apply_many", { module, subjectIds });
      if (results.every((item) => item.status === "not_attempted" && item.declined)) {
        setStage({ kind: "confirm", declined: true });
        return;
      }
      setStage({ kind: "done", items: results });
    } catch (e) {
      setStage({ kind: "failed", error: String(e) });
    }
    onApplied(module, elevated);
  };

  const removed = stage.kind === "done" ? stage.items.filter((item) => item.status === "removed").length : 0;
  const title =
    stage.kind === "confirm"
      ? t("batch.confirm", { count: batch ? plans.length : subjectIds.length })
      : stage.kind === "done" && removed === stage.items.length
        ? t("removal.done")
        : stage.kind === "done" && removed > 0
          ? t("removal.partial")
          : t(TITLES[stage.kind === "done" ? "failed" : stage.kind]);

  return (
    <Modal title={title} busy={stage.kind === "applying"} onClose={onClose}>
      <div className="dialog-body">
        {stage.kind === "confirm" && stage.declined && (
          <div className="notice" role="status">
            <strong>{t("approval.declined")}</strong>
            <p>{t("approval.nothingChanged")}</p>
          </div>
        )}
        {stage.kind === "confirm" && <ConfirmMany batch={batch} error={planError} />}
        {stage.kind === "applying" && (
          <>
            <div className="progress" aria-hidden="true" />
            <p ref={statusRef} role="status" tabIndex={-1}>
              {t(elevated ? "batch.removingApproval" : "batch.removing", { items })}
            </p>
          </>
        )}
        {stage.kind === "done" && (
          <ManyResults items={stage.items} subjectIds={subjectIds} findings={findings} plans={plans} />
        )}
        {stage.kind === "failed" && (
          <div className="notice error" role="alert">
            <strong>{t("removal.incomplete")}</strong>
            <p lang="en">{stage.error}</p>
          </div>
        )}
      </div>
      {stage.kind !== "applying" && (
        <div className="dialog-actions">
          {stage.kind === "confirm" && !planError && (!batch || plans.length > 0) && (
            <button type="button" className={permanent ? "button danger" : "button accent"} disabled={!batch} onClick={apply}>
              {elevated && <ShieldIcon />}
              {t("batch.button", { items })}
            </button>
          )}
          <button ref={focusRef} type="button" className="button" onClick={onClose}>
            {t(stage.kind === "confirm" ? "action.cancel" : "action.close")}
          </button>
        </div>
      )}
    </Modal>
  );
}

function Subject({ text }: { text: string }) {
  return <span className={isCode(text) ? "batch-subject mono" : "batch-subject"}>{text}</span>;
}

function ConfirmMany({ batch, error }: { batch: Batch | null; error: string | null }) {
  const { t, rich, bytes } = useI18n();
  if (error) {
    return (
      <div className="notice error" role="alert">
        <strong>{t("removal.planError")}</strong>
        <p lang="en">{error}</p>
        <p>{t("removal.rescan")}</p>
      </div>
    );
  }
  if (!batch) {
    return (
      <>
        <div className="progress" aria-hidden="true" />
        <p role="status">{t("removal.checking")}</p>
      </>
    );
  }
  const { plans, skipped, prompts } = batch;
  const undoable = plans.filter((p) => p.reversible);
  const permanent = plans.length - undoable.length;
  const elevated = plans.filter((p) => p.requires_elevation).length;
  const total = plans.reduce((sum, p) => sum + (p.reclaimable_bytes ?? 0), 0);
  const count = (count: number) => t("count.items", { count });
  return (
    <>
      {plans.length > 0 && (
        <div className={permanent > 0 ? "callout warning" : "callout"}>
          {permanent > 0 && (
            <p>{rich("batch.permanent", { lead: <strong>{t("removal.permanentLead")}</strong>, items: count(permanent) })}</p>
          )}
          {undoable.length > 0 && (
            <p>
              {rich(undoable.some((p) => p.requires_elevation) ? "batch.undoableElevated" : "batch.undoable", {
                lead: <strong>{t("removal.undoableLead")}</strong>,
                items: count(undoable.length),
              })}
            </p>
          )}
          {elevated > 0 && (
            <>
              <p>
                {prompts === 1
                  ? t("batch.approvalOnce", { items: count(elevated) })
                  : t("batch.approvalMany", { items: count(elevated), count: prompts, max: MAX_BATCH })}
              </p>
              <p>{t("batch.approvalScope")}</p>
            </>
          )}
        </div>
      )}
      {total > 0 && <p>{rich("removal.reclaimable", { size: <strong>{bytes(total)}</strong> })}</p>}
      {plans.length > 0 && (
        <section>
          <h3>{t("batch.subjects")}</h3>
          {/* Focusable so a long list can be scrolled from the keyboard. */}
          <ul className="steps batch-list" tabIndex={0} aria-label={t("batch.subjectsLabel")}>
            {plans.map((plan) => (
              <li key={plan.subject_id}>
                <Subject text={plan.subject} />
                <span className="batch-meta">
                  {plan.requires_elevation && <ShieldIcon />}
                  {t(plan.reversible ? "history.undoable" : "history.permanent")}
                  {plan.reclaimable_bytes != null && ` · ${bytes(plan.reclaimable_bytes)}`}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {skipped.length > 0 && (
        <section>
          <h3>{t("batch.skipped")}</h3>
          <ul className="steps batch-list" tabIndex={0} aria-label={t("batch.skippedLabel")}>
            {skipped.map(({ id, why }) => (
              <li key={id}>
                <Subject text={id} />
                <p lang="en">{why}</p>
              </li>
            ))}
          </ul>
        </section>
      )}
    </>
  );
}

const ORDER: Record<Item["status"], number> = { failed: 0, not_attempted: 1, skipped: 2, removed: 3 };
const STATUS = {
  failed: "batch.status.failed",
  not_attempted: "batch.status.notAttempted",
  skipped: "batch.status.skipped",
  removed: "batch.status.removed",
} as const;

interface ResultsProps {
  items: Item[];
  subjectIds: string[];
  findings: Finding[];
  /** The plans the confirmation showed. */
  plans: Plan[];
}

function ManyResults({ items, subjectIds, findings, plans }: ResultsProps) {
  const { t, rich, bytes } = useI18n();
  const subjects = new Map(findings.map((f) => [f.subject_id, f.subject]));
  const elevated = new Set(plans.filter((p) => p.requires_elevation).map((p) => p.subject_id));
  // Failures first; otherwise in the order removed.
  const rows = items.map((item, i) => ({ item, id: subjectIds[i] })).sort((a, b) => ORDER[a.item.status] - ORDER[b.item.status]);
  const removed = rows.filter(({ item }) => item.status === "removed");
  const freed = removed.reduce((sum, { item }) => sum + (item.status === "removed" ? (item.freed_bytes ?? 0) : 0), 0);
  const undoable = removed.filter(({ item }) => item.status === "removed" && item.reversible);
  const declined = items.filter((item) => item.status === "not_attempted" && item.declined).length;
  const stopped = items.filter((item) => item.status === "not_attempted" && !item.declined).length;
  return (
    <>
      <p>{t("batch.result", { count: removed.length, items: t("count.items", { count: items.length }) })}</p>
      {freed > 0 && <p>{rich("removal.freed", { size: <strong>{bytes(freed)}</strong> })}</p>}
      {declined > 0 && (
        <div className="notice" role="status">
          <strong>{t("approval.declined")}</strong>
          <p>{t("batch.declinedRest", { count: declined })}</p>
        </div>
      )}
      {stopped > 0 && (
        <div className="notice">
          <p>{t("batch.stopped", { count: stopped })}</p>
        </div>
      )}
      <section>
        <h3>{t("batch.outcomes")}</h3>
        <ul className="steps batch-list" tabIndex={0} aria-label={t("batch.outcomes")}>
          {rows.map(({ item, id }) => (
            <li key={id}>
              <span className="outcome" data-status={item.status}>
                {t(STATUS[item.status])}
              </span>
              <Subject text={subjects.get(id) || id} />
              {(item.status === "failed" || item.status === "skipped") && <p lang="en">{item.message}</p>}
              {item.status === "removed" && item.errors > 0 && <p>{t("batch.partly", { count: item.errors })}</p>}
            </li>
          ))}
        </ul>
      </section>
      {undoable.length > 0 && (
        <p>
          {undoable.some(({ id }) => elevated.has(id))
            ? t("removal.undoFromHistoryElevated", { button: t("history.showMachine") })
            : t("removal.undoFromHistory")}
        </p>
      )}
    </>
  );
}
