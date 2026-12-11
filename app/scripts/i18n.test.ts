// The message catalogues against the English source, and against the modules and rules the core can report.
import { expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { CATALOGUES, systemLanguage } from "../src/i18n";

const en: Record<string, unknown> = CATALOGUES.en;
const core = fileURLToPath(new URL("../../crates/core/src", import.meta.url));

const forms = (message: unknown): string[] => (typeof message === "string" ? [message] : Object.values(message as object));
const params = (text: string) => [...text.matchAll(/\{(\w+)\}/g)].map(([, name]) => name);

test("every catalogue has the English keys, each with every {param} of the English and no other", () => {
  const problems: string[] = [];
  for (const [language, catalogue] of Object.entries(CATALOGUES)) {
    const messages: Record<string, unknown> = catalogue;
    for (const key of Object.keys(en)) if (!(key in messages)) problems.push(`${language}: ${key} is missing`);
    for (const [key, message] of Object.entries(messages)) {
      if (!(key in en)) {
        problems.push(`${language}: ${key} is not an English key`);
        continue;
      }
      if (typeof message !== typeof en[key] || (typeof message === "object" && !("other" in message!))) {
        problems.push(`${language}: ${key} is not shaped like the English`);
      }
      const expected = new Set(forms(en[key]).flatMap(params));
      for (const text of forms(message)) {
        const found = new Set(params(text));
        for (const name of expected) if (!found.has(name)) problems.push(`${language}: ${key} lacks {${name}}: ${text}`);
        for (const name of found) if (!expected.has(name)) problems.push(`${language}: ${key} has unknown {${name}}`);
      }
    }
  }
  expect(problems).toEqual([]);
});

/** Rust sources of the core without their test modules. */
function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sources(path);
    if (!entry.name.endsWith(".rs") || entry.name === "tests.rs") return [];
    return [readFileSync(path, "utf8").replace(/#\[cfg\(test\)\]\s*(pub(\(crate\))?\s+)?mod tests\b[\s\S]*/, "")];
  });
}

test("every module and rule of the core has a title, and every title in the catalogue a rule", () => {
  // Rule ids are literals in the scanners, in these namespaces; junk rules are defined in rules.toml.
  const rules = new Set([
    ...sources(core).flatMap((text) =>
      [...text.matchAll(/"((?:cert|driver|leftover|privilege|startup)\.[a-z0-9.-]+)"/g)].map(([, id]) => id),
    ),
    ...[...readFileSync(join(core, "junk/rules.toml"), "utf8").matchAll(/^id = "([^"]+)"/gm)].map(([, id]) => `junk.${id}`),
  ]);
  const lib = readFileSync(join(core, "lib.rs"), "utf8");
  const ids = lib.slice(lib.indexOf("fn id("), lib.indexOf("fn title("));
  const modules = [...ids.matchAll(/=> "([a-z]+)"/g)].map(([, id]) => id);

  expect(modules.length).toBeGreaterThan(0);
  expect(rules.size).toBeGreaterThan(modules.length);
  const missing = [
    ...[...rules].map((id) => `rule.${id}`),
    ...modules.flatMap((id) => [`module.${id}.title`, `module.${id}.description`]),
  ].filter((key) => !(key in en));
  const stale = Object.keys(en).filter((key) => key.startsWith("rule.") && !rules.has(key.slice("rule.".length)));
  expect({ missing, stale }).toEqual({ missing: [], stale: [] });
});

test("the system language maps regional variants to the five languages", () => {
  const cases: [string[], string][] = [
    [["zh-CN"], "zh-Hans"],
    [["zh-SG"], "zh-Hans"],
    [["zh"], "zh-Hans"],
    [["zh-TW"], "zh-Hant"],
    [["zh-HK"], "zh-Hant"],
    [["zh-MO"], "zh-Hant"],
    [["es-MX"], "es"],
    [["ja-JP"], "ja"],
    [["en-GB"], "en"],
    [["fr-FR", "es-ES"], "es"],
    [["de-DE"], "en"],
    [[], "en"],
  ];
  for (const [preferred, language] of cases) expect([preferred, systemLanguage(preferred)]).toEqual([preferred, language]);
});
