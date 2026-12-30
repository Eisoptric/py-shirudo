import SheetPanel from "@/components/shell/SheetPanel";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { useEffect, useState } from "react";
import { useLang } from "../i18n.jsx";
import { apiFetch, short } from "../api.js";
import Badge from "./Badge.jsx";
import { Gaps, PartialBadge } from "./Coverage.jsx";

export default function CaseDrawer({ id, onClose }) {
  const { t } = useLang();
  const [data, setData] = useState(null);
  const [tab, setTab] = useState("patch");
  useEffect(() => {
    setData(null);
    apiFetch(`/api/case/${id}`).then((r) => (r.ok ? r.json() : null)).then(setData);
  }, [id]);
  const tabs = ["patch", "rounds", "oracle", "fix", "advisory"].map((k) => [k, t(`tab_${k}`)]);
  return (
    <SheetPanel title={short(id)} description={data?.target} onClose={onClose}>
        {!data ? <p className="empty">{t("case_loading")}</p> : (
          <>
            <div className="case-facts">
              <span>{data.package} {data.version}</span>
              <span>{t("case_scouted", { e: data.scouted.exploits, o: data.scouted.ordinary })}</span>
              <span>{t("case_attacked", { n: data.attempts_on_final ?? 0 })}</span>
              {data.exam && <span title={t("case_exam_hint")}>{t("case_exam", data.exam)}</span>}
              {data.perf && <span>{t("case_overhead", { p: data.perf.overhead_pct, ns: data.perf.overhead_ns })}</span>}
              <Badge tone={data.accepted ? "good" : "warn"}>
                {data.accepted ? t("passed") : (data.reason ? t(`o_${data.reason}`).replace(/^o_/, "") : t("not_passed"))}
              </Badge>
              <PartialBadge partial={data.partial} />
            </div>
            {data.partial && <div className="triage"><b>{t("cov_title")}</b><Gaps coverage={data.coverage} /></div>}
            {data.triage && (
              <p className="triage">
                <b>{t("case_triage")}：{t(`v_${data.triage.verdict}`)}</b>
                {data.triage.fixed_version ? ` · ${t("case_fixed", { v: data.triage.fixed_version })}` : ""}
                {data.fixes?.length > 0 && <>{" · "}
                  <a href={`https://github.com/advisories/${data.fixes[0]}`} target="_blank" rel="noreferrer">
                    {t("open_advisory")}
                  </a></>}
                <br />{data.triage.reason}
              </p>
            )}
            <Tabs value={tab} onValueChange={setTab}>
              <TabsList className="tabs" aria-label={short(id)}>
              {tabs.map(([key, label]) => (
                <TabsTrigger key={key} value={key}>{label}</TabsTrigger>
              ))}
            </TabsList>
              <TabsContent value={tab}>
            {tab === "patch" && <pre className="code">{data.patch || t("no_patch")}</pre>}
            {tab === "oracle" && <pre className="code">{data.oracle}</pre>}
            {tab === "fix" && <pre className="code">{data.fix || t("no_fix")}</pre>}
            {tab === "advisory" && <pre className="code prose">{data.advisory}</pre>}
            {tab === "rounds" && (
              <Table className="table">
                <TableHeader><TableRow><TableHead className="num">{t("r_round")}</TableHead><TableHead>{t("r_outcome")}</TableHead><TableHead>{t("r_red")}</TableHead>
                  <TableHead className="num">{t("r_tried")}</TableHead><TableHead className="num">{t("r_bypass")}</TableHead>
                  <TableHead className="num">{t("r_fp")}</TableHead><TableHead className="num">{t("r_known")}</TableHead></TableRow></TableHeader>
                <TableBody>
                  {data.rounds.map((r) => (
                    <TableRow key={r.round}>
                      <TableCell className="num">{r.round}</TableCell><TableCell>{r.outcome}</TableCell>
                      <TableCell>{r.mode ? t(r.mode) : "—"}</TableCell>
                      <TableCell className="num">{r.red_tried ?? "—"}</TableCell><TableCell className="num">{r.bypasses || 0}</TableCell>
                      <TableCell className="num">{r.false_positives || 0}</TableCell><TableCell className="num">{r.failures || 0}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
              </TabsContent>
            </Tabs>
          </>
        )}
    </SheetPanel>
  );
}
