import test from "node:test";
import assert from "node:assert/strict";
import { styleKey, normalizeStyle, rememberedStyle, rememberStyle } from "../src/appearance/preferences.js";

function storage(t, value) {
  const previous = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", { value, configurable: true });
  t.after(() => {
    if (previous) Object.defineProperty(globalThis, "localStorage", previous);
    else delete globalThis.localStorage;
  });
}

test("classic is the fallback, and illustrated always requires an explicit preference", () => {
  for (const value of [null, undefined, "", "other", "classic"])
    assert.equal(normalizeStyle(value), "classic");
  assert.equal(normalizeStyle("illustrated"), "illustrated");
});

test("reading the default never overwrites an existing choice", (t) => {
  const map = new Map();
  storage(t, { getItem: (key) => map.get(key), setItem: (key, value) => map.set(key, value) });
  assert.equal(rememberedStyle(), "classic");
  assert.equal(map.size, 0);
  for (const choice of ["illustrated", "classic"]) {
    rememberStyle(choice);
    assert.equal(rememberedStyle(), choice);
    assert.deepEqual([...map], [[styleKey, choice]]);
  }
});

test("storage failure defaults to classic without breaking the control", (t) => {
  const denied = () => {
    throw new Error("unavailable");
  };
  storage(t, { getItem: denied, setItem: denied });
  assert.equal(rememberedStyle(), "classic");
  assert.doesNotThrow(() => rememberStyle("illustrated"));
});
