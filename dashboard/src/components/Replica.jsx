import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Button } from "@/components/ui/button";
import { useMemo } from "react";
import { useLang } from "../i18n.jsx";
import { OUTCOME_TONE, STANDING_TONE } from "../tones.js";
import Badge from "./Badge.jsx";
import Packages from "./Packages.jsx";
import { Gaps, PartialBadge } from "./Coverage.jsx";

// Only the first is protection. A upatch that only records, or that was not
// tested against everything, is counted apart.
const STANDINGS = ["protected", "partial", "observed", "exposed"];
const count = (advisories, standing) => advisories.filter((a) => a.standing === standing).length;

// What stands in front of one advisory on this replica, in one badge.
function Standing({ advisory }) {
  const { t } = useLang();
  const u = advisory.upatch;
  if (u && u.loaded) {
    return <Badge tone={u.mode === "enforce" ? "good" : "wait"}>
      {t(u.mode === "enforce" ? "rp_enforced_here" : "rp_observed_here")}
      {u.hits ? ` · ${t(u.mode === "enforce" ? "rp_hits" : "rp_would", { n: u.hits })}` : ""}
    </Badge>;
  }
  if (u?.why_not === "offline" || u?.why_not === "outdated") {
    return <Badge tone="warn">{t(`rp_${u.why_not}`)}</Badge>;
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
              ? <Button variant="link" className="link" onClick={() => onOpen(a.case)}>{a.id}</Button>
              : <a className="plain" href={a.url} target="_blank" rel="noreferrer">{a.id}</a>}
            <Standing advisory={a} />
            <PartialBadge partial={a.standing === "partial"} />
            {a.fixed_version && <span className="sub">{t("case_fixed", { v: a.fixed_version })}</span>}
          </div>
          {a.summary && <div className="sub wide">{a.summary}</div>}
          {(a.upatch?.target || a.target) && (
            <div className="sub wide">{t("col_target")}: <code>{a.upatch?.target || a.target}</code></div>
          )}
          {!a.upatch && a.reason && <div className="sub wide">{a.reason}</div>}
          {a.upatch?.loaded && <Gaps coverage={a.coverage} />}
          {(a.reach || []).filter((v) => v.entry).map((v, i) => (
            <div className="sub wide" key={i} title={v.route}>{t("reached_via")} <code>{v.entry}</code></div>))}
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
  const deeper = below[name].total - own.length;
  const isOpen = open.has(key);
  const expandable = children.length > 0 || own.length > 0;
  return (
    <>
      <div className={`rp-row ${isOpen ? "open" : ""}`} style={{ paddingLeft: 8 + depth * 22 }}
        onClick={() => expandable && toggle(key)} role={expandable ? "button" : undefined}
        tabIndex={expandable ? 0 : undefined} aria-expanded={expandable ? isOpen : undefined}
        onKeyDown={(e) => {
          if (expandable && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); toggle(key); }
        }}>
        <span className="rp-caret">{expandable ? (isOpen ? "▾" : "▸") : "·"}</span>
        <b>{p.name}</b> <code>{p.version}</code>
        {!p.loaded && <span className="sub">{t("pk_unused")}</span>}
        <span className="rp-counts">
          {[...STANDINGS].reverse().filter((s) => count(own, s) > 0).map((s) => (
            <Badge key={s} tone={STANDING_TONE[s]}>{t(`rp_${s}`, { n: count(own, s) })}</Badge>))}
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
export default function Replica({ targets, onOpen, data, instance, setInstance, open, setOpen,
  onlyAffected, setOnlyAffected }) {
  const { t } = useLang();
  const chosen = instance && targets.some((x) => x.instance === instance)
    ? instance : (targets.find((x) => x.online) || targets[0])?.instance;

  const inventory = data?.instance === chosen && data?.inventory_only;
  const view = useMemo(() => {
    if (!data || data.inventory_only || data.instance !== chosen) return null;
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
    const every = data.packages.flatMap((p) => p.advisories);
    const standings = Object.fromEntries(STANDINGS.map((s) => [s, count(every, s)]));
    return { byName, below, roots, total, standings };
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
        <NativeSelect value={chosen || ""} onChange={(e) => setInstance(e.target.value)}
          aria-label={t("rp_pick")}>
          {targets.map((x) => (
            <NativeSelectOption key={x.instance} value={x.instance}>
              {x.service}{x.version ? ` ${x.version}` : ""} · {x.inventory_only ? x.language : x.instance}{x.online ? "" : ` (${t("host_offline")})`}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        {!inventory && <><Button variant="outline" size="sm" className={onlyAffected ? "chip on" : "chip"} onClick={() => setOnlyAffected(true)}>{t("pk_affected")}</Button>
        <Button variant="outline" size="sm" className={onlyAffected ? "chip" : "chip on"} onClick={() => setOnlyAffected(false)}>{t("all")}</Button>
        </>}
        {view && <span className="sub rp-summary">{t("rp_summary", {
          p: data.packages.length, a: view.total, ...view.standings })}</span>}
      </div>
      {inventory ? (data.online ? <>
        <p className="muted">{t("inv_origin")} · {t(`inv_${data.origin}`)}</p>
        <Packages key={chosen} packages={data.packages} inventory />
      </> : <p className="empty">{t("host_offline")}</p>) :
      !view ? <p className="empty">{t(data === null ? "replica_unavailable" : "loading")}</p> : (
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
