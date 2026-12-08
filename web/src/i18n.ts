// i18n scaffolding (gap-closure G5, inventory 188): one t() over locale
// tables. `en` is the source of truth and is type-checked - a key that does
// not exist cannot be compiled. Screens migrated so far: agent registry,
// LLM, logs (G2 system screens); the G1/G3 screens and the legacy screens
// keep their literals until the follow-up sweep.
//
// `npm run check:i18n` fails when a t("...") key used anywhere in src/ is
// missing from the en table.

const en = {
  "agents.title": "Agent registry",
  "agents.subtitle": "The built-in cast the engine runs: one planner generates every intent, N workers claim and execute them through the policy pipeline. Tool counts reflect the standard catalog every agent shares.",
  "agents.count": "Agents",
  "agents.toolCount": "Tools",
  "agents.builtin": "built-in",
  "agents.empty": "The registry is empty - the standard tool catalog failed to load.",
  "llm.title": "LLM profiles",
  "llm.subtitle": "The provider chain every engine agent calls. Lower priority runs first; on failure the next profile takes over (A/B rotation spreads workers). Keys are sealed at rest - only a hint is shown.",
  "llm.probeAll": "Probe all",
  "llm.add": "Add profile",
  "llm.profiles": "Profiles",
  "llm.probing": "Probing…",
  "logs.title": "System logs",
  "logs.subtitle": "Live backend log stream - planner / worker / traffic / guard - teed from the process logger.",
  "logs.live": "live",
  "logs.all": "All",
  "logs.info": "info",
  "logs.warn": "warn",
  "logs.error": "error",
  "logs.pause": "Pause",
  "logs.resume": "Resume",
  "logs.clear": "Clear",
} as const;

export type Locale = "en" | "de";

// de is a working demo translation; missing keys fall through to en and the
// check script only enforces en coverage.
const de: Partial<Record<keyof typeof en, string>> = {
  "agents.title": "Agenten-Registry",
  "agents.subtitle": "Die eingebaute Runde der Engine: ein Planner erzeugt jede Absicht, N Worker führen sie über die Policy-Pipeline aus.",
  "agents.count": "Agenten",
  "agents.toolCount": "Werkzeuge",
  "agents.builtin": "eingebaut",
  "llm.title": "LLM-Profile",
  "llm.probeAll": "Alle prüfen",
  "llm.add": "Profil hinzufügen",
  "llm.profiles": "Profile",
  "logs.title": "Systemprotokoll",
  "logs.live": "live",
  "logs.pause": "Pause",
  "logs.resume": "Weiter",
  "logs.clear": "Leeren",
};

const tables: Record<Locale, Partial<Record<keyof typeof en, string>>> = { en, de };

const KEY = "zerqon.locale";

export function getLocale(): Locale {
  try {
    const v = localStorage.getItem(KEY);
    if (v === "en" || v === "de") return v;
  } catch { /* private mode */ }
  return "en";
}

export function setLocale(l: Locale) {
  try {
    localStorage.setItem(KEY, l);
  } catch { /* private mode */ }
  locale = l;
}

let locale: Locale = getLocale();

export function t(key: keyof typeof en): string {
  return tables[locale]?.[key] ?? en[key];
}
