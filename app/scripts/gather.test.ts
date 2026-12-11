import { expect, test } from "bun:test";
import { type Finding, GATHER_AT, type Gathered, gather, groupBySubject, type Severity, stackSimilar } from "../src/types";

const finding = (rule: string, subject_id: string, severity: Severity = "info"): Finding => ({
  module: "startup",
  rule,
  severity,
  title: rule,
  subject: subject_id,
  subject_id,
  detail: "",
  evidence: {},
});

const removal = { summary: "", requires_elevation: false, available: true, reversible: true };

test("only rows of a rule with enough Info findings and nothing to remove are gathered, where the first was", () => {
  const many = Array.from({ length: GATHER_AT }, (_, i) => finding("present", `p${i}`));
  const findings = [
    finding("unsigned", "p0", "medium"),
    ...many,
    ...Array.from({ length: GATHER_AT - 1 }, (_, i) => finding("few", `f${i}`)),
    ...Array.from({ length: GATHER_AT }, (_, i) => ({ ...finding("junk", `j${i}`), remediation: removal })),
  ];
  const listed = gather(stackSimilar(groupBySubject(findings)));
  const gathered = listed.filter((row): row is Gathered => !Array.isArray(row));

  // p0 has a medium finding too, so its row stays out and the rule falls one short.
  expect(gathered).toEqual([]);
  const more = gather(stackSimilar(groupBySubject([...findings, finding("present", "extra")])));
  const [group] = more.filter((row): row is Gathered => !Array.isArray(row));
  expect(group.rule).toBe("present");
  expect(group.rows.map(([g]) => g.key)).toEqual([...many.slice(1).map((f) => f.subject_id), "extra"]);
  expect(more.length).toBe(1 + 1 + (GATHER_AT - 1) + GATHER_AT);
  expect(more.indexOf(group)).toBe(1);
});

test("a row with several such rules goes under the first that has enough", () => {
  const both = Array.from({ length: GATHER_AT }, (_, i) => [finding("disabled", `b${i}`), finding("expired", `b${i}`)]).flat();
  const expiredOnly = [finding("expired", "e0"), finding("expired", "e1")];
  const listed = gather(stackSimilar(groupBySubject([...both, ...expiredOnly])));
  expect(listed.map((row) => (Array.isArray(row) ? row[0].key : `${row.rule} ${row.rows.length}`))).toEqual([
    `disabled ${GATHER_AT}`,
    "expired 2",
  ]);
});
