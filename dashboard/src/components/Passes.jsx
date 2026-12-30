import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { useLang } from "../i18n.jsx";

const compact = (n) => (n >= 1e6 ? `${(n / 1e6).toFixed(2)}M` : n >= 1e3 ? `${Math.round(n / 1e3)}k` : `${n}`);

// What each scan pass cost and what came of it.
export default function Passes({ passes, total }) {
  const { t, clock, span } = useLang();
  if (!passes.length) return <p className="empty">{t("no_passes")}</p>;
  return (
    <>
      <p className="muted totals">
        {t("ps_total", { calls: total.calls, input: compact(total.input_tokens), output: compact(total.output_tokens) })}
      </p>
      <div className="scroll short">
        <Table className="table records">
          <TableHeader>
            <TableRow><TableHead>{t("ps_when")}</TableHead><TableHead>{t("ps_took")}</TableHead><TableHead className="num">{t("ps_calls")}</TableHead>
              <TableHead className="num">{t("ps_in")}</TableHead><TableHead className="num">{t("ps_out")}</TableHead>
              <TableHead>{t("col_outcome")}</TableHead></TableRow>
          </TableHeader>
          <TableBody>
            {passes.map((p) => (
              <TableRow key={p.started}>
                <TableCell>{clock(p.started)}</TableCell>
                <TableCell data-label={t("ps_took")}>{span(p.finished - p.started)}</TableCell>
                <TableCell className="num" data-label={t("ps_calls")}>{p.calls}</TableCell>
                <TableCell className="num" data-label={t("ps_in")}>{compact(p.input_tokens)}</TableCell>
                <TableCell className="num" data-label={t("ps_out")}>{compact(p.output_tokens)}</TableCell>
                <TableCell className="sub wide" data-label={t("col_outcome")}>
                  {Object.entries(p.counts).filter(([k]) => k !== "target_not_loaded" && k !== "not_reachable")
                    .map(([k, n]) => `${n} ${t(`o_${k}`)}`).join(" · ") || "—"}
                  {p.stopped ? ` · ${t("ps_stopped")}` : ""}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </>
  );
}
