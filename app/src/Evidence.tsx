import { Fragment } from "react";
import { formatSpace, humanize, isDate } from "./format";
import { Named, useI18n } from "./i18n";
import { type Finding, isRecord, isRootCert, needsElevation, type RootCert } from "./types";
import { Copyable } from "./ui";

const CERT_FIELDS = new Set([
  "subject",
  "sha1",
  "sha256",
  "location",
  "origin",
  "not_before",
  "not_after",
  "key_algorithm",
  "key_bits",
  "has_private_key",
  "disabled_since",
]);

const BYTES_KEY = /(^|_)(bytes|size)$/;
const TECHNICAL_KEY = /(^|_)(path|key|command|cmd|service|task|inf|id|guid|file|folder|dir)s?($|_)/;

/** Paths, registry keys, command lines and identifiers are shown verbatim and can be copied. */
const isTechnical = (key: string, text: string) =>
  /\\|:\/\//.test(text) || (!/\s/.test(text) && /[.:{}@]/.test(text)) || TECHNICAL_KEY.test(key);

const isExpired = (cert: RootCert) => new Date(cert.not_after).getTime() < Date.now();

export function Validity({ cert }: { cert: RootCert }) {
  const { t, date } = useI18n();
  return (
    <>
      {t("cert.validity", { from: date(cert.not_before), to: date(cert.not_after) })}
      {isExpired(cert) && <span className="expired">{t("cert.expired")}</span>}
    </>
  );
}

/** Keys whose values are enumeration names, such as `uninstall_entry`, rather than text from the machine. */
const ENUM_KEYS = new Set(["source", "category", "type", "start", "direction", "action", "on", "rights", "matched_by"]);

/** A record of two plain values, such as a source and a count, which a list shows on one line. */
const isPair = (value: unknown): value is Record<string, unknown> =>
  isRecord(value) && Object.keys(value).length === 2 && Object.values(value).every((v) => !isRecord(v) && !Array.isArray(v));

function Pair({ record }: { record: Record<string, unknown> }) {
  const { t } = useI18n();
  return Object.entries(record)
    .filter(([, value]) => value != null)
    .map(([key, value], i) => (
      <Fragment key={key}>
        {i > 0 && " · "}
        <span className="muted">
          <Named k={`evidence.${key}`} english={humanize(key)} />
          {t("list.colon")}
        </span>
        <Value name={key} value={value} partial={false} />
      </Fragment>
    ));
}

/** `partial`: byte counts are lower bounds because measuring needed administrator rights. */
function Value({ name, value, partial }: { name: string; value: unknown; partial: boolean }) {
  const i18n = useI18n();
  const { t, date, lookup } = i18n;
  if (Array.isArray(value)) {
    const items = value.filter((item) => item != null);
    if (items.length === 0) return t("state.none");
    return (
      <ul className="values">
        {items.map((item, i) => (
          <li key={i}>{isPair(item) ? <Pair record={item} /> : <Value name={name} value={item} partial={false} />}</li>
        ))}
      </ul>
    );
  }
  if (isRecord(value)) {
    return (
      <dl className="facts nested">
        <Fields entries={Object.entries(value)} />
      </dl>
    );
  }
  if (typeof value === "boolean") return t(value ? "value.yes" : "value.no");
  if (typeof value === "number") {
    if (BYTES_KEY.test(name)) {
      const space = { bytes: value, unmeasured: partial ? 1 : 0 };
      return <span title={t("evidence.bytesTitle", { count: value })}>{formatSpace(i18n, space)}</span>;
    }
    return Math.abs(value) >= 10_000 ? i18n.number(value) : String(value);
  }
  const text = String(value);
  if (isDate(text)) {
    return (
      <time dateTime={text} title={text}>
        {date(text)}
      </time>
    );
  }
  // Another finding about the same thing, by its rule.
  if (name === "finding") return <Named k={`rule.${text}`} english={text} />;
  if (ENUM_KEYS.has(name)) {
    const label = lookup(`value.${name}.${text}`);
    if (label) return label;
    const words = humanize(text);
    return <span lang="en">{words.charAt(0).toUpperCase() + words.slice(1)}</span>;
  }
  return isTechnical(name, text) ? <Copyable label={lookup(`evidence.${name}`) ?? humanize(name)} value={text} /> : text;
}

function Fields({ entries, partial = false }: { entries: [string, unknown][]; partial?: boolean }) {
  return entries
    .filter(([, value]) => value != null)
    .map(([key, value]) => (
      <Fragment key={key}>
        <dt>
          <Named k={`evidence.${key}`} english={humanize(key)} />
        </dt>
        <dd>
          <Value name={key} value={value} partial={partial} />
        </dd>
      </Fragment>
    ));
}

function Certificate({ cert }: { cert: RootCert }) {
  const { t, date } = useI18n();
  return (
    <dl className="facts">
      <dt>{t("cert.subject")}</dt>
      <dd>{cert.subject}</dd>
      <dt>{t("cert.trustedBy")}</dt>
      <dd>
        <Named k={`cert.location.${cert.location}`} english={cert.location} />
      </dd>
      <dt>{t("cert.source")}</dt>
      <dd>
        <Named k={`cert.origin.${cert.origin}`} english={cert.origin} />
      </dd>
      <dt>{t("cert.valid")}</dt>
      <dd>
        <Validity cert={cert} />
      </dd>
      {cert.disabled_since && (
        <>
          <dt>{t("cert.status")}</dt>
          <dd>{t("cert.disabledSince", { date: date(cert.disabled_since) })}</dd>
        </>
      )}
      <dt>{t("cert.publicKey")}</dt>
      <dd>{t("cert.keyBits", { algorithm: cert.key_algorithm, bits: String(cert.key_bits) })}</dd>
      <dt>{t("cert.privateKey")}</dt>
      <dd>{t(cert.has_private_key ? "cert.privateKeyPresent" : "cert.privateKeyAbsent")}</dd>
      <dt>SHA-1</dt>
      <dd>
        <Copyable label="SHA-1" value={cert.sha1} />
      </dd>
      <dt>SHA-256</dt>
      <dd>
        <Copyable label="SHA-256" value={cert.sha256} />
      </dd>
      <Fields entries={Object.entries(cert).filter(([key]) => !CERT_FIELDS.has(key))} />
    </dl>
  );
}

function Evidence({ value }: { value: unknown }) {
  if (value == null) return null;
  if (isRootCert(value)) return <Certificate cert={value} />;
  return (
    <dl className="facts">
      <Fields entries={isRecord(value) ? Object.entries(value) : [["evidence", value]]} partial={needsElevation(value)} />
    </dl>
  );
}

/** Evidence of one thing: once when its findings agree on it, otherwise under each finding's title. */
export function GroupEvidence({ findings }: { findings: Finding[] }) {
  const first = JSON.stringify(findings[0].evidence);
  if (findings.every((f) => JSON.stringify(f.evidence) === first)) return <Evidence value={findings[0].evidence} />;
  return findings.map(
    (f, i) =>
      f.evidence != null && (
        <section key={i} className="evidence">
          <h4>
            <Named k={`rule.${f.rule}`} english={f.title} />
          </h4>
          <Evidence value={f.evidence} />
        </section>
      ),
  );
}
