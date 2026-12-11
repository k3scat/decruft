import { getVersion } from "@tauri-apps/api/app";
import { useEffect, useId, useState } from "react";
import { LANGUAGE_NAMES, LANGUAGES, systemLanguage, useI18n } from "./i18n";
import { ScheduleSetting, type useSchedule } from "./Schedule";
import type { ModuleInfo } from "./types";
import { Copyable } from "./ui";

const THEMES = ["system", "light", "dark"] as const;
type Theme = (typeof THEMES)[number];
const STORED_THEME = "decruft.theme";

export const storedTheme = (): Theme => THEMES.find((t) => t === localStorage.getItem(STORED_THEME)) ?? "system";

/** Light or dark overrides the system's colour scheme, through `color-scheme` in styles.css. */
export function applyTheme(theme: Theme) {
  if (theme === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;
}

// As the core and the elevated helper name them; File Explorer's address bar expands the variables.
const USER_DATA = String.raw`%LOCALAPPDATA%\Decruft`;
const MACHINE_DATA = String.raw`%ProgramData%\Decruft\history`;

interface Props {
  schedule: ReturnType<typeof useSchedule>;
  /** `undefined` until known. */
  hasBaseline: boolean | undefined;
  modules: ModuleInfo[];
}

export default function Settings({ schedule, hasBaseline, modules }: Props) {
  const { t, choice, choose } = useI18n();
  const [theme, setTheme] = useState(storedTheme);
  const [version, setVersion] = useState("");
  const languageId = useId();
  const themeId = useId();

  useEffect(() => {
    getVersion().then(setVersion);
  }, []);

  const changeTheme = (next: Theme) => {
    applyTheme(next);
    if (next === "system") localStorage.removeItem(STORED_THEME);
    else localStorage.setItem(STORED_THEME, next);
    setTheme(next);
  };

  return (
    <>
      <header className="header">
        <h1>{t("nav.settings")}</h1>
      </header>
      <ul className="records">
        <li className="setting">
          <div>
            <label htmlFor={languageId}>{t("settings.language")}</label>
            <p className="muted">{t("settings.languageNote")}</p>
          </div>
          <select
            id={languageId}
            className="select"
            value={choice ?? ""}
            onChange={(e) => choose(LANGUAGES.find((l) => l === e.target.value) ?? null)}
          >
            <option value="">{t("settings.languageSystem", { language: LANGUAGE_NAMES[systemLanguage()] })}</option>
            {LANGUAGES.map((language) => (
              <option key={language} value={language} lang={language}>
                {LANGUAGE_NAMES[language]}
              </option>
            ))}
          </select>
        </li>
        <li className="setting">
          <label htmlFor={themeId}>{t("settings.theme")}</label>
          <select
            id={themeId}
            className="select"
            value={theme}
            onChange={(e) => changeTheme(THEMES.find((t) => t === e.target.value) ?? "system")}
          >
            <option value="system">{t("settings.themeSystem")}</option>
            <option value="light">{t("settings.themeLight")}</option>
            <option value="dark">{t("settings.themeDark")}</option>
          </select>
        </li>
        <ScheduleSetting state={schedule} hasBaseline={hasBaseline} modules={modules} />
      </ul>
      <section className="about">
        <h2>{t("settings.about")}</h2>
        <ul className="records">
          <li className="record">
            <strong>Decruft</strong>
            <dl className="facts">
              <dt>{t("settings.version")}</dt>
              <dd>{version}</dd>
              <dt>{t("settings.licence")}</dt>
              <dd>MIT OR Apache-2.0</dd>
            </dl>
          </li>
          <li className="record">
            <p>{t("settings.userData")}</p>
            <Copyable label={t("settings.userData")} value={USER_DATA} />
          </li>
          <li className="record">
            <p>{t("settings.machineData")}</p>
            <Copyable label={t("settings.machineData")} value={MACHINE_DATA} />
          </li>
        </ul>
      </section>
    </>
  );
}
