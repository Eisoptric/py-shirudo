import test from "node:test";
import assert from "node:assert/strict";
import {
  securityReport,
  clearSummaries,
  readSummaries,
  rememberSummary,
} from "../src/lib/security-report.js";

function fixture() {
  return {
    now: 10,
    targets: [],
    packages: [],
    advisories: [],
    tree: { generation: 0, signed: false, upatches: [] },
    deployment: { observing: 0, enforcing: 0, blocked: null },
    settings: { hidden: "sensitive" },
    events: [{ detail: "sensitive" }],
  };
}

test("unknown measurements stay unknown and offline examples do not change deployment counters", () => {
  const report = securityReport(
    fixture(),
    [{ start: 1, end: 100, scenario: "missing", result: "halted", frames: 3, private: "sensitive" }],
    true,
  );
  assert.equal(report.stale, true);
  assert.equal(report.patches.blocked, null);
  assert.equal(report.patches.signed, null);
  assert.equal(report.isolatedChecks, null);
  assert.equal(report.offlineSimulations[0].targetRequests, 0);
  assert.equal(JSON.stringify(report).includes("sensitive"), false);
});

test("group replicas by service and version while keeping inventory, isolated and live evidence separate", () => {
  const data = fixture();
  const a = { service: "orders", version: "2", online: true, last_seen: 8, host: "sensitive" };
  data.targets = [
    a,
    { ...a, online: false, last_seen: 7 },
    { ...a, version: "1" },
    { ...a, service: "catalog", inventory_only: true },
  ];
  data.packages = [{ name: "sensitive" }, { inventory_only: true }];
  data.adapters = {
    services: [{ verified: true, live_verified: false }],
    runtimes: [{ checked_at: 8, verified: true }, { checked_at: null }],
    lab: { finished: 9 },
  };
  const report = securityReport(data);
  assert.equal(report.services.length, 3);
  assert.equal(report.services[0].total, 2);
  assert.equal(report.services[0].online, 1);
  assert.equal(report.services[0].lastReport, new Date(8000).toISOString());
  assert.equal(report.services[2].inventoryOnly, true);
  assert.equal(report.inventoryOnlyVersions, 1);
  assert.equal(report.isolatedChecks.passed, 1);
  assert.equal(report.liveAdapters.confirmed, 0);
  assert.equal(JSON.stringify(report).includes("sensitive"), false);
});

test("tab history is bounded, de-duplicated and cleared on sign-out", () => {
  let value = null;
  globalThis.sessionStorage = {
    getItem: () => value,
    setItem: (_, v) => {
      value = v;
    },
    removeItem: () => {
      value = null;
    },
  };
  try {
    for (let n = 1; n < 18; n++) {
      const run = { start: n, end: n + 2, scenario: "normal", result: "aborted", entries: [] };
      rememberSummary(run);
      rememberSummary(run);
    }
    assert.equal(readSummaries().length, 10);
    assert.equal(readSummaries()[0].start, 17);
    clearSummaries();
    assert.deepEqual(readSummaries(), []);
    value = "bad data";
    assert.deepEqual(readSummaries(), []);
  } finally {
    delete globalThis.sessionStorage;
  }
});
