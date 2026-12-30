// A report is an allowlisted projection of the already-authorized dashboard view.
// Never serialize state, raw events, settings, host IDs, source or credentials.
const historyKey = "dependa-shirudo.offline-summaries.v1";
const millis = (n) => Number.isSafeInteger(n) && n > 0 && n < 8640000000000000;
const timestamp = (seconds) =>
  Number.isFinite(seconds) && millis(Math.round(seconds * 1000))
    ? new Date(seconds * 1000).toISOString()
    : null;

function summary(item) {
  if (
    !item ||
    !millis(item.start) ||
    !millis(item.end) ||
    item.end < item.start ||
    !["normal", "missing"].includes(item.scenario) ||
    !["done", "halted", "aborted"].includes(item.result) ||
    !Number.isInteger(item.frames) ||
    item.frames < 0 ||
    item.frames > 4
  )
    return null;
  const { start, end, scenario, result, frames } = item;
  return { start, end, scenario, result, frames };
}

export function readSummaries() {
  try {
    const saved = JSON.parse(sessionStorage.getItem(historyKey));
    return Array.isArray(saved) ? saved.slice(0, 10).map(summary).filter(Boolean) : [];
  } catch {
    return [];
  }
}

export function rememberSummary(run) {
  const item = summary({ ...run, frames: run.entries.length });
  if (!item) return;
  try {
    const next = [item, ...readSummaries().filter((r) => r.start !== item.start)].slice(0, 10);
    sessionStorage.setItem(historyKey, JSON.stringify(next));
  } catch {
    /* The original report is still downloadable on the simulation page. */
  }
}

export function clearSummaries() {
  try {
    sessionStorage.removeItem(historyKey);
  } catch {
    /* Optional tab storage. */
  }
}

export function securityReport(state, simulations = [], stale = false) {
  const { targets, tree, deployment, adapters } = state;
  const groups = new Map();
  for (const target of targets) {
    const key = JSON.stringify([target.service, target.version, !!target.inventory_only]);
    const item = groups.get(key) || {
      name: target.service,
      version: target.version || null,
      inventoryOnly: !!target.inventory_only,
      online: 0,
      total: 0,
      seen: 0,
    };
    item.total++;
    if (target.online) item.online++;
    if (Number.isFinite(target.last_seen)) item.seen = Math.max(item.seen, target.last_seen);
    groups.set(key, item);
  }
  const services = [...groups.values()].map(({ seen, ...item }) => ({
    ...item,
    lastReport: timestamp(seen),
  }));
  const runtimes = adapters?.runtimes ?? [];
  const tested = runtimes.filter((r) => r.checked_at != null);
  const policies = adapters?.services ?? [];
  return {
    schema: 1,
    asOf: timestamp(state.now),
    stale,
    services,
    replicas: { online: targets.filter((t) => t.online).length, total: targets.length },
    packageVersions: state.packages.length,
    inventoryOnlyVersions: state.packages.filter((p) => p.inventory_only).length,
    advisoryMatches: state.advisories.length,
    patches: {
      published: tree.upatches.length,
      generation: tree.generation || null,
      signed: tree.generation ? !!tree.signed : null,
      observing: deployment.observing,
      enforcing: deployment.enforcing,
      blocked: deployment.blocked ?? null,
      review: tree.upatches.filter((p) => p.review?.length).length,
    },
    liveAdapters: adapters
      ? { confirmed: policies.filter((p) => p.live_verified).length, mapped: policies.length }
      : null,
    isolatedChecks: adapters
      ? {
          completed: timestamp(adapters.lab?.finished),
          running: !!adapters.lab?.running,
          passed: tested.filter((r) => r.verified).length,
          tested: tested.length,
          total: runtimes.length,
        }
      : null,
    offlineSimulations: simulations
      .slice(0, 10)
      .map(summary)
      .filter(Boolean)
      .map((s) => ({
        simulated: true,
        targetRequests: 0,
        scenario: s.scenario,
        result: s.result,
        frames: s.frames,
        started: new Date(s.start).toISOString(),
        ended: new Date(s.end).toISOString(),
      })),
  };
}
