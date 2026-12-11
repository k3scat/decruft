import { useId, useState } from "react";
import { GroupEvidence, Validity } from "./Evidence";
import { ruleTitle } from "./format";
import { Named, useI18n } from "./i18n";
import { IgnoreActions, IgnoredLabel, type IgnoreHandlers } from "./Ignore";
import { RemoveAction } from "./Removal";
import { type Finding, type Gathered, type Group, isRemovable, reclaimable } from "./types";
import { Badge, Chevron, SpaceSize } from "./ui";

function Size({ groups }: { groups: Group[] }) {
  const space = reclaimable(groups);
  return space && <SpaceSize space={space} />;
}

export interface FindingActions extends IgnoreHandlers {
  onRemove: (finding: Finding) => void;
  /** One removable finding per subject. */
  onRemoveMany: (findings: Finding[]) => void;
}

/** Subjects chosen for removal together, by subject id. */
export interface Selection {
  selected: ReadonlySet<string>;
  toggle: (subjectIds: string[], on: boolean) => void;
}

/** The subject ids among the stacked things that can be removed now. */
export const removableIds = (stack: Group[]) =>
  stack.filter((group) => group.findings.some(isRemovable)).map((group) => group.findings[0].subject_id);

function Pick({ stack, selection }: { stack: Group[]; selection: Selection }) {
  const { t } = useI18n();
  const ids = removableIds(stack);
  if (ids.length === 0) return null;
  const chosen = ids.filter((id) => selection.selected.has(id)).length;
  return (
    <input
      type="checkbox"
      className="pick"
      checked={chosen === ids.length}
      ref={(box) => {
        if (box) box.indeterminate = chosen > 0 && chosen < ids.length;
      }}
      onChange={(e) => selection.toggle(ids, e.target.checked)}
      aria-label={t("batch.select", { subject: stack[0].findings[0].subject })}
    />
  );
}

interface DetailsProps {
  findings: Finding[];
  actions: FindingActions;
  /** The row head already shows why it is ignored. */
  labelled?: boolean;
}

function Details({ findings, actions, labelled = false }: DetailsProps) {
  return (
    <>
      <div className="actions">
        <RemoveAction findings={findings} onRemove={actions.onRemove} />
        <IgnoreActions findings={findings} handlers={actions} labelled={labelled} />
      </div>
      <GroupEvidence findings={findings} />
    </>
  );
}

function StackedItem({ group, actions }: { group: Group; actions: FindingActions }) {
  const [open, setOpen] = useState(false);
  const bodyId = useId();
  const { cert, findings } = group;
  return (
    <li>
      <button
        type="button"
        className="item-head"
        aria-expanded={open}
        aria-controls={bodyId}
        onClick={() => setOpen(!open)}
      >
        <span className="mono">{cert ? cert.sha1.slice(0, 8) : findings[0].subject_id}</span>
        <span className="muted">{cert ? <Validity cert={cert} /> : <Size groups={[group]} />}</span>
        <Chevron />
      </button>
      <div id={bodyId} className="item-body" hidden={!open}>
        <Details findings={findings} actions={actions} />
      </div>
    </li>
  );
}

/** Every stacked thing has the same detail for this finding's rule. */
const sameDetail = (stack: Group[], finding: Finding) =>
  stack.every((group) => group.findings.find((f) => f.rule === finding.rule)?.detail === finding.detail);

interface RowProps {
  stack: Group[];
  actions: FindingActions;
  /** Rows of a list with a selection get a checkbox where something can be removed. */
  selection?: Selection;
}

/** One thing, or several that share subject, rules and severity, with their findings. */
export default function FindingRow({ stack, actions, selection }: RowProps) {
  const i18n = useI18n();
  const { t } = i18n;
  const [open, setOpen] = useState(false);
  const bodyId = useId();
  const [{ cert, findings }] = stack;
  const worst = findings[0];
  const stacked = stack.length > 1;
  // Shown in the head when the row is one thing whose findings were all ignored for one reason.
  const ignored = !stacked && findings.every((f) => f.ignored?.reason === worst.ignored?.reason) && worst.ignored;

  return (
    <li className="group" data-severity={worst.severity}>
      {selection && <Pick stack={stack} selection={selection} />}
      <button
        type="button"
        className="group-head"
        aria-expanded={open}
        aria-controls={bodyId}
        onClick={() => setOpen(!open)}
      >
        <Badge severity={worst.severity} />
        <span className="subject">{worst.subject || <Named k={`rule.${worst.rule}`} english={worst.title} />}</span>
        {(cert || stacked) && (
          <span className="where">
            {cert && `${t(cert.location === "current_user" ? "finding.thisUser" : "finding.allUsers")} · `}
            {stacked
              ? t(cert ? "count.certificates" : "count.items", { count: stack.length })
              : cert && <span className="mono">{cert.sha1.slice(0, 8)}</span>}
          </span>
        )}
        <Size groups={stack} />
        <Chevron />
        {worst.subject && <span className="summary">{findings.map((f) => ruleTitle(i18n, f)).join(" · ")}</span>}
        {ignored && (
          <span className="reason">
            <IgnoredLabel ignored={ignored} />
          </span>
        )}
      </button>
      <div id={bodyId} className="group-body" hidden={!open}>
        <ul className="findings">
          {findings.map((finding, i) => (
            <li key={i}>
              <div className="finding-head">
                <Badge severity={finding.severity} />
                <h3>
                  <Named k={`rule.${finding.rule}`} english={finding.title} />
                </h3>
                <code className="rule">{finding.rule}</code>
              </div>
              {sameDetail(stack, finding) ? (
                <p lang="en">{finding.detail}</p>
              ) : (
                <p>{t(cert ? "finding.differCertificates" : "finding.differItems")}</p>
              )}
            </li>
          ))}
        </ul>
        {stacked ? (
          <ul className="items" aria-label={t(cert ? "finding.certificates" : "finding.items")}>
            {stack.map((group) => (
              <StackedItem key={group.key} group={group} actions={actions} />
            ))}
          </ul>
        ) : (
          <Details findings={findings} actions={actions} labelled={!!ignored} />
        )}
      </div>
    </li>
  );
}

/** Rows of one rule that only inform, behind one row with the rule's title and how many things they are about. */
export function GatheredRow({ gathered: { rule, rows }, actions }: { gathered: Gathered; actions: FindingActions }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const bodyId = useId();
  const [{ cert, findings }] = rows[0];
  const named = findings.find((f) => f.rule === rule)!;
  const things = rows.reduce((count, stack) => count + stack.length, 0);
  return (
    <li className="group gathered" data-severity="info">
      <button type="button" className="group-head" aria-expanded={open} aria-controls={bodyId} onClick={() => setOpen(!open)}>
        <Badge severity="info" />
        <span className="subject">
          <Named k={`rule.${rule}`} english={named.title} />
        </span>
        <span className="where">{t(cert ? "count.certificates" : "count.items", { count: things })}</span>
        <Size groups={rows.flat()} />
        <Chevron />
      </button>
      <ul id={bodyId} className="groups" hidden={!open}>
        {rows.map((stack) => (
          <FindingRow key={stack[0].key} stack={stack} actions={actions} />
        ))}
      </ul>
    </li>
  );
}
