// Keep an explicit choice from earlier builds, never persist an implicit default.
export const styleKey = "depend-shirudo.private.appearance";
export const normalizeStyle = (value) => (value === "illustrated" ? "illustrated" : "classic");

export function rememberedStyle() {
  try {
    return normalizeStyle(localStorage.getItem(styleKey));
  } catch {
    return "classic";
  }
}

export function rememberStyle(value) {
  try {
    localStorage.setItem(styleKey, normalizeStyle(value));
  } catch {
    // The switch still works for the current tab when browser storage is disabled.
  }
}
