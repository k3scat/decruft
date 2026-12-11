import { createContext, createElement, Fragment, type ReactNode, useContext, useEffect, useMemo, useState } from "react";
import en, { type Key, type Messages } from "./en";
import es from "./es";
import ja from "./ja";
import zhHans from "./zh-Hans";
import zhHant from "./zh-Hant";

export const LANGUAGES = ["en", "es", "zh-Hans", "zh-Hant", "ja"] as const;
export type Language = (typeof LANGUAGES)[number];

export const CATALOGUES: Record<Language, Messages> = { en, es, "zh-Hans": zhHans, "zh-Hant": zhHant, ja };

/** Each language in its own name. */
export const LANGUAGE_NAMES: Record<Language, string> = {
  en: "English",
  es: "Español",
  "zh-Hans": "简体中文",
  "zh-Hant": "繁體中文",
  ja: "日本語",
};

/** The first of the webview's preferred languages that Decruft has, any region of it; English otherwise. */
export function systemLanguage(preferred: readonly string[] = navigator.languages): Language {
  for (const tag of preferred) {
    // Maximizing gives every Chinese tag its script: zh-TW, zh-HK and zh-MO are Hant, zh-CN and zh-SG Hans.
    const { language, script } = new Intl.Locale(tag).maximize();
    if (language === "zh") return script === "Hant" ? "zh-Hant" : "zh-Hans";
    const match = LANGUAGES.find((l) => l === language);
    if (match) return match;
  }
  return "en";
}

const STORED = "decruft.language";

/** The language chosen in Settings; `null` follows the system. */
export const storedLanguage = (): Language | null => LANGUAGES.find((l) => l === localStorage.getItem(STORED)) ?? null;

type Source = typeof en;
type Text<K extends Key> = Source[K] extends string ? Source[K] : Source[K][keyof Source[K]];
type Names<S> = S extends `${string}{${infer Name}}${infer Rest}` ? Name | Names<Rest> : never;
type Params<K extends Key, V> = [Names<Text<K>>] extends [never] ? [] : [params: Record<Names<Text<K>>, V>];

const UNITS = ["B", "KB", "MB", "GB", "TB"];

function localize(language: Language) {
  const messages = CATALOGUES[language];
  const numbers = new Intl.NumberFormat(language);
  const decimals = new Intl.NumberFormat(language, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  const plurals = new Intl.PluralRules(language);
  const lists = new Intl.ListFormat(language);
  // UTC so dates match the scanner's own detail text and do not shift a day with the local zone.
  const dates = new Intl.DateTimeFormat(language, { dateStyle: "medium", timeZone: "UTC" });
  const dateTimes = new Intl.DateTimeFormat(language, { dateStyle: "medium", timeStyle: "short" });
  const times = new Intl.DateTimeFormat(language, { timeStyle: "short" });

  const parts = (key: Key, params: Record<string, unknown> = {}) => {
    const message = messages[key];
    const text = typeof message === "string" ? message : (message[plurals.select(Number(params.count))] ?? message.other);
    return text.split(/\{(\w+)\}/).map((part, i) => {
      if (i % 2 === 0) return part;
      const value = params[part];
      return typeof value === "number" ? numbers.format(value) : (value as ReactNode);
    });
  };

  return {
    language,
    t: <K extends Key>(key: K, ...[params]: Params<K, string | number>) => parts(key, params).join(""),
    /** Like `t`, with elements among the parameters. */
    rich: <K extends Key>(key: K, ...[params]: Params<K, ReactNode>) => createElement(Fragment, null, ...parts(key, params)),
    /** The entry for a key made at run time, such as from a rule id; undefined when there is none. */
    lookup: (key: string): string | undefined => {
      const message = (messages as Record<string, unknown>)[key];
      return typeof message === "string" ? message : undefined;
    },
    number: (n: number) => numbers.format(n),
    list: (items: string[]) => lists.format(items),
    /** Binary units, like the CLI and File Explorer. */
    bytes: (bytes: number) => {
      let value = bytes;
      let unit = 0;
      while (value >= 1024 && unit < UNITS.length - 1) {
        value /= 1024;
        unit++;
      }
      return `${unit === 0 ? numbers.format(bytes) : decimals.format(value)} ${UNITS[unit]}`;
    },
    date: (rfc3339: string) => {
      const date = new Date(rfc3339);
      return Number.isNaN(date.getTime()) ? rfc3339 : dates.format(date);
    },
    dateTime: (rfc3339: string) => dateTimes.format(new Date(rfc3339)),
    time: (date: Date) => times.format(date),
  };
}

export type I18n = ReturnType<typeof localize> & {
  /** The language chosen in Settings; `null` follows the system. */
  choice: Language | null;
  choose: (choice: Language | null) => void;
};

const Context = createContext<I18n>(null!);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [choice, setChoice] = useState(storedLanguage);
  const language = choice ?? systemLanguage();
  const value = useMemo<I18n>(
    () => ({
      ...localize(language),
      choice,
      choose: (next) => {
        if (next) localStorage.setItem(STORED, next);
        else localStorage.removeItem(STORED);
        setChoice(next);
      },
    }),
    [language, choice],
  );
  useEffect(() => {
    document.documentElement.lang = language;
  }, [language]);
  return <Context value={value}>{children}</Context>;
}

export const useI18n = () => useContext(Context);

/** The catalogue's name for something the core names, or else the core's own English name, marked as English. */
export function Named({ k, english }: { k: string; english: string }) {
  const text = useI18n().lookup(k);
  return text ?? <span lang="en">{english}</span>;
}
