import { useMemo, useState } from "react";
import { useLang } from "../i18n.jsx";
import { OUTCOME_TONE } from "../tones.js";
import Badge from "./Badge.jsx";
import { PartialBadge } from "./Coverage.jsx";

const PUBLISHED = new Set(["staged_observe", "accepted"]);

export default function Advisories({ rows, onOpen }) {
  const { t } = useLang();
  const [filter, setFilter] = useState("all");
  const [query, setQuery] = useState("");
  const groups = useMemo(() => {
    const seen = {};
    rows.forEach((r) => { seen[r.outcome] = (seen[r.outcome] || 0) + 1; });
    return Object.entries(seen).sort((a, b) => b[1] - a[1]);
  }, [rows]);
  const shown = rows.filter((r) => (filter === "all" || r.outcome === filter) &&
    (!query || `${r.id} ${r.package} ${r.summary} ${r.target || ""}`.toLowerCase().includes(query.toLowerCase())));
  return (
    <>
      <div className="filters">
        <button className={filter === "all" ? "chip on" : "chip"} onClick={() => setFilter("all")}>{t("all")} {rows.length}</button>
        {groups.map(([key, count]) => (
          <button key={key} className={filter === key ? "chip on" : "chip"} onClick={() => setFilter(key)}>
            {t(`o_${key}`)} {count}
          </button>
        ))}
        <input placeholder={t("search")} value={query} onChange={(e) => setQuery(e.target.value)} />
      </div>
      <div className="scroll">
        <table className="table">
          <thead><tr><th>{t("col_advisory")}</th><th>{t("col_package")}</th><th>{t("col_triage")}</th>
            <th>{t("col_target")}</th><th>{t("col_outcome")}</th></tr></thead>
          <tbody>
            {shown.map((r) => {
              const outcome = { label: t(`o_${r.outcome}`), tone: OUTCOME_TONE[r.outcome] || "idle" };
              return (
                <tr key={r.key}>
                  <td>{r.case ? <button className="link" onClick={() => onOpen(r.case)}>{r.id}</button>
                    : <a className="plain" href={r.url} target="_blank" rel="noreferrer">{r.id}</a>}
                    <div className="sub">{r.summary}</div></td>
                  <td>{r.package} <span className="sub">{r.version}</span></td>
                  <td>{r.verdict ? <span title={r.triage_reason}>{t(`v_${r.verdict}`)}</span> : "—"}</td>
                  <td>{r.target ? <code>{r.target}</code> : "—"}</td>
                  <td><Badge tone={outcome.tone}>{outcome.label}</Badge>{" "}
                    <PartialBadge partial={PUBLISHED.has(r.outcome) && !(r.coverage && !r.coverage.gaps.length)} />
                    {r.reason && <div className="sub" title={r.reason}>{r.reason}</div>}
                    {(r.reach || []).filter((v) => v.entry).map((v, i) => (
                      <div className="sub" key={i} title={v.route}>{t("reached_via")} <code>{v.entry}</code></div>))}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!shown.length && <p className="empty">{t("no_match")}</p>}
      </div>
    </>
  );
}
