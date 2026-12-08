// Theme switcher (gap-closure G5, inventory 189): the console's palette is
// CSS variables, so a theme is a `data-theme` attribute on <html> plus one
// variable override block in styles.css. "system" follows the OS and reacts
// to changes while the page is open.

export type ThemeName = "dark" | "light" | "system";

const KEY = "zerqon.theme";

export function getTheme(): ThemeName {
  try {
    const v = localStorage.getItem(KEY);
    if (v === "dark" || v === "light" || v === "system") return v;
  } catch { /* private mode */ }
  return "system";
}

export function setTheme(name: ThemeName) {
  try {
    localStorage.setItem(KEY, name);
  } catch { /* private mode */ }
  applyTheme(name);
}

export function applyTheme(name: ThemeName) {
  const resolved = name === "system"
    ? (window.matchMedia?.("(prefers-color-scheme: light)").matches ? "light" : "dark")
    : name;
  document.documentElement.dataset.theme = resolved;
}

// initTheme applies the stored choice and keeps "system" live.
export function initTheme() {
  applyTheme(getTheme());
  const mq = window.matchMedia?.("(prefers-color-scheme: light)");
  mq?.addEventListener?.("change", () => applyTheme(getTheme()));
}
