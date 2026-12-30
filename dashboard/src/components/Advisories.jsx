import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { useMemo } from "react";
import { useLang } from "../i18n.jsx";
import { OUTCOME_TONE } from "../tones.js";
import Badge from "./Badge.jsx";
import { PartialBadge } from "./Coverage.jsx";

const PUBLISHED = new Set(["staged_observe", "accepted"]);

export default function Advisories({ rows, onOpen, filter, setFilter, query, setQuery }) {
  const { t } = useLang();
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
        <Button variant="outline" size="sm" className={filter === "all" ? "chip on" : "chip"} onClick={() => setFilter("all")}>{t("all")} {rows.length}</Button>
        {groups.map(([key, count]) => (
          <Button variant="outline" size="sm" key={key} className={filter === key ? "chip on" : "chip"} onClick={() => setFilter(key)}>
            {t(`o_${key}`)} {count}
          </Button>
        ))}
        <Input type="search" aria-label={t("search")} placeholder={t("search")} value={query} onChange={(e) => setQuery(e.target.value)} />
      </div>
      <div className="scroll">
        <Table className="table records advisory-rows">
          <TableHeader><TableRow><TableHead>{t("col_advisory")}</TableHead><TableHead>{t("col_package")}</TableHead><TableHead>{t("col_triage")}</TableHead>
            <TableHead>{t("col_target")}</TableHead><TableHead>{t("col_outcome")}</TableHead></TableRow></TableHeader>
          <TableBody>
            {shown.map((r) => {
              const outcome = { label: t(`o_${r.outcome}`), tone: OUTCOME_TONE[r.outcome] || "idle" };
              return (
                <TableRow key={r.key}>
                  <TableCell>{r.case ? <Button variant="link" className="link" onClick={() => onOpen(r.case)}>{r.id}</Button>
                    : <a className="plain" href={r.url} target="_blank" rel="noreferrer">{r.id}</a>}
                    <div className="sub">{r.summary}</div></TableCell>
                  <TableCell data-label={t("col_package")}>{r.package} <span className="sub">{r.version}</span></TableCell>
                  <TableCell data-label={t("col_triage")}>{r.verdict ? <span title={r.triage_reason}>{t(`v_${r.verdict}`)}</span> : "—"}</TableCell>
                  <TableCell data-label={t("col_target")}>{r.target ? <code>{r.target}</code> : "—"}</TableCell>
                  <TableCell data-label={t("col_outcome")}><Badge tone={outcome.tone}>{outcome.label}</Badge>{" "}
                    <PartialBadge partial={PUBLISHED.has(r.outcome) && !(r.coverage && !r.coverage.gaps.length)} />
                    {r.reason && <div className="sub" title={r.reason}>{r.reason}</div>}
                    {(r.reach || []).filter((v) => v.entry).map((v, i) => (
                      <div className="sub" key={i} title={v.route}>{t("reached_via")} <code>{v.entry}</code></div>))}</TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
        {!shown.length && <p className="empty">{t("no_match")}</p>}
      </div>
    </>
  );
}
