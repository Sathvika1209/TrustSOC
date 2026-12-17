export const THEME_STORAGE_KEY = "trustsoc-theme";
export const THEMES = Object.freeze({
  DARK: "dark",
  LIGHT: "light",
});

export function isValidTheme(value) {
  return value === THEMES.DARK || value === THEMES.LIGHT;
}

export function resolveInitialTheme({ storage, matchMedia } = {}) {
  const store = storage ?? globalThis?.localStorage;
  try {
    const saved = store?.getItem?.(THEME_STORAGE_KEY);
    if (isValidTheme(saved)) {
      return saved;
    }
  } catch {
    // Ignore storage read failures in restricted environments.
  }

  const matcher =
    matchMedia ??
    (typeof globalThis?.matchMedia === "function"
      ? (query) => globalThis.matchMedia(query)
      : null);
  try {
    if (matcher?.("(prefers-color-scheme: light)")?.matches) {
      return THEMES.LIGHT;
    }
  } catch {
    // Ignore matchMedia errors.
  }

  return THEMES.DARK;
}

export function persistTheme(theme, storage = globalThis?.localStorage) {
  if (!isValidTheme(theme)) {
    return;
  }
  try {
    storage?.setItem?.(THEME_STORAGE_KEY, theme);
  } catch {
    // Ignore storage write failures.
  }
}

export function applyTheme(theme, rootDocument = globalThis?.document) {
  const next = isValidTheme(theme) ? theme : THEMES.DARK;
  const docEl = rootDocument?.documentElement;
  if (docEl) {
    docEl.setAttribute("data-theme", next);
    if (docEl.style) {
      docEl.style.colorScheme = next;
    }
  }
  const themeMeta = rootDocument?.querySelector?.('meta[name="theme-color"]');
  if (themeMeta?.setAttribute) {
    themeMeta.setAttribute("content", next === THEMES.LIGHT ? "#f3f5f8" : "#0b1018");
  }
  return next;
}

export function toggleThemeValue(currentTheme) {
  return currentTheme === THEMES.LIGHT ? THEMES.DARK : THEMES.LIGHT;
}
