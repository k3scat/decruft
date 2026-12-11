// Renders the real app, its commands answered by mock.ts, in headless Edge and saves a screenshot of each view
// and state for every system language, size and colour scheme asked for.
// Usage: bun shoot.ts [output folder] [--lang=en-US,ja-JP] [--width=1280,900] [--scheme=light,dark] [--only=overview,settings]
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { build, type InlineConfig, preview } from "vite";
import { CATALOGUES, systemLanguage } from "../src/i18n";
import type { Key } from "../src/i18n/en";
import { type Finding, type FindingId, gather, groupBySubject, isRemovable, stackSimilar } from "../src/types";

const here = (path: string) => fileURLToPath(new URL(path, import.meta.url));
const { values: options, positionals } = parseArgs({
  args: Bun.argv.slice(2),
  allowPositionals: true,
  options: {
    lang: { type: "string", default: "en-US" },
    width: { type: "string", default: "1280,900" },
    scheme: { type: "string", default: "light,dark" },
    only: { type: "string" },
  },
});
const list = (value: string) => value.split(",").filter(Boolean);
const out = resolve(positionals[0] ?? here("shots"));
const fixtures = here("fixtures/fixtures.json");
if (!existsSync(fixtures)) await Bun.$`bun ${here("fixtures.ts")}`;
const { modules, targets, scans, ignore, machineHistory } = await Bun.file(fixtures).json();
const { csp } = (await Bun.file(here("../src-tauri/tauri.conf.json")).json()).app.security;

// The build embeds the fixtures, so it goes to a throwaway folder, as does Edge's profile.
const temp = mkdtempSync(join(tmpdir(), "decruft-preview-"));
const profile = join(temp, "profile");

// The app's own Vite config, with the Tauri API answered by mock.ts.
const config: InlineConfig = {
  configFile: here("../vite.config.ts"),
  root: here(".."),
  logLevel: "error",
  resolve: { alias: { "@tauri-apps/api/core": here("mock.ts"), "@tauri-apps/api/app": here("mock.ts"), "@tauri-apps/api/event": here("mock.ts") } },
  build: { outDir: join(temp, "dist"), emptyOutDir: true },
  // The app's own policy, so that anything it would block in the app fails here too.
  preview: { headers: { "Content-Security-Policy": csp } },
};
await build(config);
const server = await preview(config);
const origin = server.resolvedUrls!.local[0];

// Playwright cannot reach a browser from Bun on Windows, so Edge is driven over the DevTools protocol directly:
// started headless with a throwaway profile, in one tab.
const edge = Bun.spawn([
  join(process.env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)", "Microsoft\\Edge\\Application\\msedge.exe"),
  "--headless",
  "--remote-debugging-port=0",
  `--user-data-dir=${profile}`,
  "--no-first-run",
  "--disable-extensions",
  "--disable-background-networking",
  "--disable-component-update",
  "--force-color-profile=srgb",
], { stderr: "ignore" });

async function devTools() {
  for (let tries = 0; tries < 100; tries++) {
    // A new handle each time: one made before the file exists keeps saying it does not.
    const file = Bun.file(join(profile, "DevToolsActivePort"));
    const [port] = (await file.exists()) ? (await file.text()).split("\n") : [];
    if (port) return `http://127.0.0.1:${port}`;
    await Bun.sleep(100);
  }
  throw new Error("Edge did not start");
}

const problems: string[] = [];

/** The first visible element matching the selector whose text includes `text`, as a page expression. */
const find = (selector: string, text = "") =>
  `[...document.querySelectorAll(${JSON.stringify(selector)})].find((el) => el.textContent.includes(${JSON.stringify(text)}) && el.checkVisibility())`;

class Tab {
  private next = 0;
  private pending = new Map<number, { resolve: (result: any) => void; reject: (error: Error) => void }>();

  private constructor(private ws: WebSocket) {
    ws.onmessage = ({ data }) => {
      const { id, result, error, method, params } = JSON.parse(String(data));
      if (id) {
        const call = this.pending.get(id)!;
        this.pending.delete(id);
        if (error) call.reject(new Error(error.message));
        else call.resolve(result);
      } else if (method === "Runtime.exceptionThrown") {
        problems.push(params.exceptionDetails.exception?.description ?? params.exceptionDetails.text);
      } else if (method === "Log.entryAdded" && params.entry.level === "error" && !params.entry.url?.endsWith("/favicon.ico")) {
        problems.push(`${params.entry.text} ${params.entry.url ?? ""}`);
      } else if (method === "Runtime.consoleAPICalled" && params.type === "error") {
        problems.push(params.args.map((arg: { value?: unknown; description?: string }) => arg.value ?? arg.description).join(" "));
      }
    };
  }

  static async open(endpoint: string) {
    const target = await (await fetch(`${endpoint}/json/new?about:blank`, { method: "PUT" })).json();
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((opened, failed) => Object.assign(ws, { onopen: opened, onerror: failed }));
    const tab = new Tab(ws);
    await tab.send("Runtime.enable");
    await tab.send("Log.enable");
    return tab;
  }

  /** The system's language, as the webview reports it in `navigator.languages`, and its colour scheme. */
  async emulate(locale: string, width: number, scheme: string) {
    await this.send("Emulation.setLocaleOverride", { locale });
    const userAgent = await this.evaluate("navigator.userAgent");
    await this.send("Emulation.setUserAgentOverride", { userAgent, acceptLanguage: locale });
    await this.send("Emulation.setDeviceMetricsOverride", { width, height: 800, deviceScaleFactor: 1, mobile: false });
    await this.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: scheme }] });
  }

  send(method: string, params = {}): Promise<any> {
    const id = ++this.next;
    this.ws.send(JSON.stringify({ id, method, params }));
    return new Promise((resolve, reject) => this.pending.set(id, { resolve, reject }));
  }

  async evaluate(expression: string) {
    const { result, exceptionDetails } = await this.send("Runtime.evaluate", { expression, returnByValue: true });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  }

  async waitFor(expression: string) {
    for (let tries = 0; tries < 100; tries++) {
      const value = await this.evaluate(expression);
      if (value) return value;
      await Bun.sleep(50);
    }
    throw new Error(`Timed out waiting for ${expression}`);
  }

  async goto(url: string) {
    // Each shot starts with nothing chosen in Settings.
    await this.send("Storage.clearDataForOrigin", { origin: new URL(url).origin, storageTypes: "local_storage" });
    // The old page would satisfy the wait below until the new one replaces it.
    await this.evaluate("window.stale = true");
    await this.send("Page.navigate", { url });
    await this.waitFor(`!window.stale && document.querySelector(".header") && !document.querySelector(".nav-state .spin")`);
  }

  /** A real click in the middle of the element. */
  async click(selector: string, text?: string) {
    const point = await this.waitFor(`(() => {
      const el = ${find(selector, text)};
      if (!el) return null;
      el.scrollIntoView({ block: "nearest" });
      const box = el.getBoundingClientRect();
      return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
    })()`);
    for (const type of ["mousePressed", "mouseReleased"]) {
      await this.send("Input.dispatchMouseEvent", { type, ...point, button: "left", clickCount: 1 });
    }
  }

  /** Picks an option of a `<select>` as a person would, by its value. */
  select(selector: string, value: string) {
    return this.evaluate(`(() => {
      const select = ${find(selector)};
      select.value = ${JSON.stringify(value)};
      select.dispatchEvent(new Event("change", { bubbles: true }));
    })()`);
  }

  async type(selector: string, text: string) {
    await this.click(selector);
    await this.send("Input.insertText", { text });
  }

  top(selector: string) {
    return this.evaluate(`${find(selector)}.scrollIntoView({ block: "start" })`);
  }

  async screenshot(path: string) {
    // Away from anything with a hover style.
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: 0, y: 0 });
    const { data } = await this.send("Page.captureScreenshot", { format: "png" });
    await Bun.write(path, Buffer.from(data, "base64"));
  }
}

// Controls are found by their text in the language of the run.
let t = (key: Key) => CATALOGUES.en[key] as string;
const title = (module: string) => t(`module.${module}.title` as Key);
const open = (tab: Tab, name: string) => tab.click(".nav-item", name);
const shown = (selector: string, text?: string) => `!!${find(selector, text)}`;

/** Opens the first row, and its first item when it stacks several things, so that the evidence shows. */
async function expand(tab: Tab) {
  await tab.click(".group-head");
  if (await tab.evaluate(shown(".item-head"))) await tab.click(".item-head");
}

async function remove(tab: Tab, { module, subject_id }: { module: string; subject_id: string }) {
  await open(tab, title(module));
  await tab.type(".search", subject_id);
  await tab.click(".group-head");
  await tab.click("button", t("removal.remove"));
  await tab.waitFor(shown("dialog .steps"));
}

/** Selects every removable finding of the module, then, unless only selecting, opens the batch dialog and removes. */
async function batch(tab: Tab, module: string, stage: "selected" | "confirm" | "done") {
  await open(tab, title(module));
  await tab.click("button", t("batch.selectAll"));
  await tab.waitFor(shown(".selection-bar"));
  if (stage === "selected") return;
  await tab.click(".selection-bar button", t("batch.removeSelected"));
  await tab.waitFor(shown("dialog .batch-list"));
  if (stage === "confirm") return;
  await tab.click("dialog .dialog-actions .button");
  await tab.waitFor(shown("dialog .outcome, dialog .notice"));
}

type Shot = [name: string, act: (tab: Tab) => Promise<unknown>, query?: string];

// The fixtures hold what the scanned machine has, so shots that need something it lacks are left out.
const when = (shown: boolean, ...shots: Shot[]) => (shown ? shots : []);
const findings = (module: string): Finding[] => scans[module] ?? [];
const isIgnored = (f: Finding) =>
  ignore.some((i: FindingId) => i.module === f.module && i.rule === f.rule && i.subject_id === f.subject_id);
const rows = (module: string) => gather(stackSimilar(groupBySubject(findings(module).filter((f) => !isIgnored(f)))));

const shots: Shot[] = [
  ["overview", async () => {}],
  ...modules.flatMap(({ id }: { id: string }): Shot[] => [
    [id, (tab) => open(tab, title(id))],
    ...when(rows(id).length > 0, [
      `${id}-expanded`,
      async (tab) => {
        await open(tab, title(id));
        await expand(tab);
        await tab.top(".group");
      },
    ]),
    ...when(findings(id).some(isIgnored), [
      `${id}-ignored`,
      async (tab) => {
        await open(tab, title(id));
        await tab.click(".section-toggle");
        await tab.top(".ignored");
      },
    ]),
  ]),
  // The informational rows of a rule, which the module's own shot shows gathered into one row, opened.
  ...["startup", "drivers"].flatMap((id) =>
    when(rows(id).some((row) => !Array.isArray(row)), [
      `${id}-gathered-open`,
      async (tab) => {
        await open(tab, title(id));
        await tab.click(".gathered > .group-head");
        await tab.top(".gathered");
      },
    ]),
  ),
  // A finding of a rule whose evidence needs a look, found by the core's English title.
  ...[
    ["finding-vulnerable-driver", "drivers", "Driver known to be vulnerable"],
    ["finding-driver-list-checked", "drivers", "Driver files checked against"],
    ["finding-app-data", "leftovers", "Application data of software"],
  ].flatMap(([name, module, english]) =>
    when(findings(module).some((f) => f.title.includes(english)), [
      name,
      async (tab) => {
        await open(tab, title(module));
        await tab.type(".search", english);
        await expand(tab);
        await tab.top(".group");
      },
    ]),
  ),
  ...Object.entries(targets).map(([kind, target]): Shot => [`removal-${kind}`, (tab) => remove(tab, target)]),
  ...when(
    findings("leftovers").some(isRemovable),
    ["batch-selection", (tab) => batch(tab, "leftovers", "selected")],
    ["batch-dialog", (tab) => batch(tab, "leftovers", "confirm"), "mixed"],
    ["batch-results", (tab) => batch(tab, "leftovers", "done")],
    ["batch-declined", (tab) => batch(tab, "leftovers", "done"), "declined"],
  ),
  ...when(rows("certs").length > 0, [
    "ignore-dialog",
    async (tab) => {
      await open(tab, title("certs"));
      await expand(tab);
      await tab.click("button", t("ignore.action"));
      await tab.type("dialog textarea", "Issued by our company's internal CA for the intranet.");
    },
  ]),
  ["changes-empty", (tab) => open(tab, t("nav.changes")), "no-baseline"],
  [
    "changes-baseline",
    async (tab) => {
      await open(tab, t("nav.changes"));
      await tab.waitFor(shown("p time"));
    },
  ],
  [
    "changes-compared",
    async (tab) => {
      await open(tab, t("nav.changes"));
      await tab.click("button", t("changes.compare"));
      await tab.waitFor(shown(".changes"));
    },
  ],
  [
    "changes-opened-from-notification",
    async (tab) => {
      await tab.waitFor(shown(".changes"));
      await tab.evaluate("window.scrollTo(0, 0)");
    },
    "open-changes",
  ],
  ["history", (tab) => open(tab, t("nav.history"))],
  ...when(machineHistory.length > 0, [
    "history-machine",
    async (tab) => {
      await open(tab, t("nav.history"));
      await tab.click("button", t("history.showMachine"));
      await tab.waitFor(shown(".pill", t("history.machineWide")));
    },
  ]),
  ["history-empty", (tab) => open(tab, t("nav.history")), "empty-history"],
  ["errors-overview", async () => {}, "fail"],
  ["errors-module", (tab) => open(tab, title("privilege")), "fail"],
  ["errors-history", (tab) => open(tab, t("nav.history")), "fail"],
  ["settings", (tab) => open(tab, t("nav.settings"))],
  ...[
    ["settings-schedule", ""],
    ["settings-schedule-dev", "schedule-dev"],
    ["settings-schedule-no-baseline", "no-baseline&schedule-off"],
  ].map(([name, query]): Shot => [
    name,
    async (tab) => {
      await open(tab, t("nav.settings"));
      await tab.waitFor(shown(".setting", t("schedule.title")));
      await tab.top(".setting:nth-child(3)");
    },
    query || undefined,
  ]),
  [
    "settings-theme",
    async (tab) => {
      await open(tab, t("nav.settings"));
      const scheme = await tab.evaluate(`matchMedia("(prefers-color-scheme: dark)").matches`);
      await tab.select(".setting:nth-child(2) select", scheme ? "light" : "dark");
    },
  ],
];
const only = options.only ? list(options.only) : null;
const selected = shots.filter(([name]) => !only || only.includes(name));

let count = 0;
try {
  const tab = await Tab.open(await devTools());
  for (const locale of list(options.lang)) {
    const language = systemLanguage([locale]);
    t = (key) => {
      const message = CATALOGUES[language][key];
      return typeof message === "string" ? message : message.other;
    };
    for (const width of list(options.width).map(Number)) {
      for (const scheme of list(options.scheme)) {
        await tab.emulate(locale, width, scheme);
        for (const [name, act, query] of selected) {
          await tab.goto(query ? `${origin}?${query}` : origin);
          await act(tab);
          await tab.screenshot(`${out}/${language}/${width}-${scheme}/${name}.png`);
          count++;
        }
      }
    }
  }
} finally {
  edge.kill();
  await edge.exited;
  server.httpServer.close();
  rmSync(temp, { recursive: true, force: true, maxRetries: 10 });
}
if (problems.length > 0) {
  console.error([...new Set(problems)].join("\n"));
  process.exit(1);
}
console.log(`${count} screenshots in ${out}`);
