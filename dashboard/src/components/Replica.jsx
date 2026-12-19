import { apiFetch } from "../api.js";
import { useEffect, useMemo, useState } from "react";
import { useLang } from "../i18n.jsx";
import { OUTCOME_TONE } from "../tones.js";
import Badge from "./Badge.jsx";

const GUARDED = new Set(["staged_observe", "accepted"]);
const OPEN = new Set(["queued", "to_build", "new", "error", "target_not_loaded", "not_reachable"]);

// What stands in front of one advisory on this replica, in one badge.
function Standing({ advisory }) {
  const { t } = useLang();
  const u = advisory.upatch;
  if (u && u.loaded) {
    return <Badge tone={u.mode === "enforce" ? "bad" : "wait"}>
      {t(u.mode === "enforce" ? "rp_enforced_here" : "rp_observed_here")}
      {u.hits ? ` · ${t("rp_hits", { n: u.hits })}` : ""}
    </Badge>;
  }
  if (u) return <Badge tone="warn">{t("rp_not_loaded_here")}{u.why_not ? ` · ${u.why_not}` : ""}</Badge>;
  return <Badge tone={OUTCOME_TONE[advisory.outcome] || "idle"}>{t(`o_${advisory.outcome}`)}</Badge>;
}

function Advisories({ rows, onOpen }) {
  const { t } = useLang();
  return (
    <ul className="rp-advisories">
      {rows.map((a) => (
        <li key={a.id}>
          <div className="rp-adv-head">
            {a.case
              ? <button className="link" onClick={() => onOpen(a.case)}>{a.id}</button>
              : <a className="plain" href={a.url} target="_blank" rel="noreferrer">{a.id}</a>}
            <Standing advisory={a} />
            {a.fixed_version && <span className="sub">{t("case_fixed", { v: a.fixed_version })}</span>}
          </div>
          {a.summary && <div className="sub wide">{a.summary}</div>}
          {(a.upatch?.target || a.target) && (
            <div className="sub wide">{t("col_target")}: <code>{a.upatch?.target || a.target}</code></div>
          )}
          {!a.upatch && a.reason && <div className="sub wide">{a.reason}</div>}
          {(a.reach || []).filter((v) => v.entry).map((v) => (
            <div className="sub wide" key={v.source_sha256} title={v.route}>{t("reached_via")} <code>{v.entry}</code></div>))}
        </li>
      ))}
    </ul>
  );
}

function Node({ name, byName, below, path, depth, open, toggle, onOpen, onlyAffected }) {
  const { t } = useLang();
  const p = byName[name];
  const key = [...path, name].join(">");
  const children = p.requires.filter((r) => byName[r] && !path.includes(r) && r !== name
    && (!onlyAffected || below[r].total > 0));
  const own = p.advisories;
  const guarded = own.filter((a) => a.upatch?.loaded).length;
  const exposed = own.length - guarded;
  const deeper = below[name].total - own.length;
  const isOpen = open.has(key);
  const expandable = children.length > 0 || own.length > 0;
  return (
    <>
      <div className={`rp-row ${isOpen ? "open" : ""}`} style={{ paddingLeft: 8 + depth * 22 }}
        onClick={() => expandable && toggle(key)} role={expandable ? "button" : undefined}>
        <span className="rp-caret">{expandable ? (isOpen ? "▾" : "▸") : "·"}</span>
        <b>{p.name}</b> <code>{p.version}</code>
        {!p.loaded && <span className="sub">{t("pk_unused")}</span>}
        <span className="rp-counts">
          {exposed > 0 && <Badge tone="warn">{t("rp_exposed", { n: exposed })}</Badge>}
          {guarded > 0 && <Badge tone="good">{t("rp_guarded", { n: guarded })}</Badge>}
          {deeper > 0 && <span className="sub">{t("rp_below", { n: deeper })}</span>}
        </span>
      </div>
      {isOpen && own.length > 0 && (
        <div style={{ paddingLeft: 30 + depth * 22 }}><Advisories rows={own} onOpen={onOpen} /></div>
      )}
      {isOpen && depth < 10 && children.map((child) => (
        <Node key={`${key}>${child}`} name={child} byName={byName} below={below}
          path={[...path, name]} depth={depth + 1} open={open} toggle={toggle} onOpen={onOpen}
          onlyAffected={onlyAffected} />
      ))}
    </>
  );
}

// One replica: its dependency chain as a tree, each package opening onto
// the advisories that match it and what stands in front of each, here.
export default function Replica({ targets, onOpen }) {
  const { t } = useLang();
  const [instance, setInstance] = useState(null);
  const [data, setData] = useState(null);
  const [open, setOpen] = useState(new Set());
  const [onlyAffected, setOnlyAffected] = useState(true);

  const chosen = instance && targets.some((x) => x.instance === instance)
    ? instance : (targets.find((x) => x.online) || targets[0])?.instance;

  useEffect(() => {
    if (!chosen) return undefined;
    let alive = true;
    const load = () => apiFetch(`/api/replica/${encodeURIComponent(chosen)}`)
      .then((r) => (r.ok ? r.json() : null)).then((d) => alive && setData(d)).catch(() => {});
    load();
    const timer = setInterval(load, 4000);
    return () => { alive = false; clearInterval(timer); };
  }, [chosen]);

  const view = useMemo(() => {
    if (!data || data.instance !== chosen) return null;
    const byName = Object.fromEntries(data.packages.map((p) => [p.name, p]));
    // Advisories in a package and everything beneath it, each package counted once.
    const below = {};
    const reach = (name, seen) => {
      if (seen.has(name) || !byName[name]) return;
      seen.add(name);
      byName[name].requires.forEach((r) => reach(r, seen));
    };
    for (const p of data.packages) {
      const seen = new Set();
      reach(p.name, seen);
      below[p.name] = { total: [...seen].reduce((n, x) => n + byName[x].advisories.length, 0) };
    }
    const required = new Set(data.packages.flatMap((p) => p.requires));
    let roots = data.packages.filter((p) => !required.has(p.name)).map((p) => p.name);
    if (!roots.length) roots = data.packages.map((p) => p.name);   // only cycles: show them all
    const total = data.packages.reduce((n, p) => n + p.advisories.length, 0);
    const guarded = data.packages.reduce((n, p) => n + p.advisories.filter((a) => a.upatch?.loaded).length, 0);
    return { byName, below, roots, total, guarded };
  }, [data, chosen]);

  if (!targets.length) return <p className="empty">{t("no_targets")}</p>;
  const toggle = (key) => setOpen((old) => {
    const next = new Set(old);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });
  const roots = view ? view.roots.filter((r) => !onlyAffected || view.below[r].total > 0) : [];

  return (
    <>
      <div className="filters">
        <select value={chosen || ""} onChange={(e) => { setInstance(e.target.value); setOpen(new Set()); }}
          aria-label={t("rp_pick")}>
          {targets.map((x) => (
            <option key={x.instance} value={x.instance}>
              {x.service}{x.version ? ` ${x.version}` : ""} · {x.instance}{x.online ? "" : ` (${t("host_offline")})`}
            </option>
          ))}
        </select>
        <button className={onlyAffected ? "chip on" : "chip"} onClick={() => setOnlyAffected(true)}>{t("pk_affected")}</button>
        <button className={onlyAffected ? "chip" : "chip on"} onClick={() => setOnlyAffected(false)}>{t("all")}</button>
        {view && <span className="sub rp-summary">{t("rp_summary", {
          p: data.packages.length, a: view.total, g: view.guarded, e: view.total - view.guarded })}</span>}
      </div>
      {!view ? <p className="empty">{t("loading")}</p> : (
        <div className="scroll rp-tree">
          {!data.has_requires && <p className="muted">{t("rp_flat")}</p>}
          {roots.map((r) => (
            <Node key={r} name={r} byName={view.byName} below={view.below} path={[]} depth={0}
              open={open} toggle={toggle} onOpen={onOpen} onlyAffected={onlyAffected} />
          ))}
          {!roots.length && <p className="empty">{t("rp_clean")}</p>}
        </div>
      )}
    </>
  );
}
