import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useState } from "react";
import { useLang } from "../i18n.jsx";
import Badge from "./Badge.jsx";

// The dependency chain the targets report, with what is known about each
// package: how many advisories match, and what stands in front of them.
export default function Packages({ packages, all, setAll, inventory = false }) {
  const { t } = useLang();
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(100);
  if (!packages.length) return <p className="empty">{t("no_packages")}</p>;
  const affected = packages.filter((p) => p.advisories > 0);
  const text = query.trim().toLowerCase();
  const group = all || inventory ? packages : affected;
  const shown = text ? group.filter(p =>
    [p.name, p.version, p.ecosystem || "PyPI"].join(" ").toLowerCase().includes(text)) : group;
  const scoped = inventory || packages.some((p) => p.inventory_only);
  return (
    <>
      <div className="filters">
        {!inventory && <>
        <Button variant="outline" size="sm" className={all ? "chip" : "chip on"} onClick={() => setAll(false)}>
          {t("pk_affected")} {affected.length}
        </Button>
        <Button variant="outline" size="sm" className={all ? "chip on" : "chip"} onClick={() => setAll(true)}>
          {t("all")} {packages.length}
        </Button>
        </>}
        {inventory && <span>{t("inv_count", { n: packages.length })}</span>}
        <Input type="search" value={query} placeholder={t("inv_search")} aria-label={t("inv_search")}
          onChange={(e) => { setQuery(e.target.value); setLimit(100); }} />
        {text && <span role="status" className="sub">{shown.length} / {group.length}</span>}
      </div>
      {scoped && <p className="muted">{t("inv_coverage")}</p>}
      {!shown.length ? <p className="empty">{t("inv_empty")}</p> :
      <div className="scroll short">
        <Table className="table records">
          <TableHeader>
            <TableRow><TableHead>{t("col_package")}</TableHead><TableHead>{t("pk_version")}</TableHead>
              <TableHead>{t("inv_ecosystem")}</TableHead>
              {!inventory && <><TableHead>{t("pk_use")}</TableHead>
              <TableHead className="num">{t("flow_advisories")}</TableHead><TableHead className="num">{t("mode_enforce")}</TableHead>
              <TableHead className="num">{t("mode_observe")}</TableHead><TableHead className="num">{t("pk_open")}</TableHead>
              <TableHead className="num">{t("pk_none")}</TableHead><TableHead>{t("pk_fix")}</TableHead></>}</TableRow>
          </TableHeader>
          <TableBody>
            {shown.slice(0, limit).map((p) => (
              <TableRow key={JSON.stringify([p.ecosystem || "PyPI", p.name, p.version])}>
                <TableCell><b>{p.name}</b></TableCell>
                <TableCell data-label={t("pk_version")}><code>{p.version}</code></TableCell>
                <TableCell data-label={t("inv_ecosystem")}>{p.ecosystem || "PyPI"}</TableCell>
                {!inventory && (p.inventory_only ?
                  <TableCell colSpan={7} data-label={t("pk_use")}><Badge tone="idle">{t("inv_only")}</Badge></TableCell> : <>
                <TableCell data-label={t("pk_use")}>{p.loaded
                  ? <Badge tone="good">{t("pk_modules", { n: p.modules })}</Badge>
                  : <Badge tone="idle">{t("pk_unused")}</Badge>}</TableCell>
                <TableCell className="num" data-label={t("flow_advisories")}>{p.advisories || "—"}</TableCell>
                <TableCell className="num" data-label={t("mode_enforce")}>{p.enforcing || "—"}</TableCell>
                <TableCell className="num" data-label={t("mode_observe")}>{p.observing || "—"}</TableCell>
                <TableCell className="num" data-label={t("pk_open")}>{p.open || "—"}</TableCell>
                <TableCell className="num" data-label={t("pk_none")}>{p.no_upatch || "—"}</TableCell>
                <TableCell data-label={t("pk_fix")}>{p.fix ? <code>{p.fix}</code> : "—"}</TableCell>
                </>)}
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {shown.length > limit && <Button variant="outline" size="sm" onClick={() => setLimit(n => n + 100)}>
          {t("inv_more")} · {limit} / {shown.length}
        </Button>}
      </div>}
    </>
  );
}
