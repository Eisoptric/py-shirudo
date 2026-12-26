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
    <div className="drawer-wrap" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()}>
        <header>
          <div><h2>{short(id)}</h2>{data && <code>{data.target}</code>}</div>
          <button className="quiet" onClick={onClose}>{t("close")}</button>
        </header>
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
            <nav className="tabs">
              {tabs.map(([key, label]) => (
                <button key={key} className={tab === key ? "on" : ""} onClick={() => setTab(key)}>{label}</button>
              ))}
            </nav>
            {tab === "patch" && <pre className="code">{data.patch || t("no_patch")}</pre>}
            {tab === "oracle" && <pre className="code">{data.oracle}</pre>}
            {tab === "fix" && <pre className="code">{data.fix || t("no_fix")}</pre>}
            {tab === "advisory" && <pre className="code prose">{data.advisory}</pre>}
            {tab === "rounds" && (
              <table className="table">
                <thead><tr><th className="num">{t("r_round")}</th><th>{t("r_outcome")}</th><th>{t("r_red")}</th>
                  <th className="num">{t("r_tried")}</th><th className="num">{t("r_bypass")}</th>
                  <th className="num">{t("r_fp")}</th><th className="num">{t("r_known")}</th></tr></thead>
                <tbody>
                  {data.rounds.map((r) => (
                    <tr key={r.round}>
                      <td className="num">{r.round}</td><td>{r.outcome}</td>
                      <td>{r.mode ? t(r.mode) : "—"}</td>
                      <td className="num">{r.red_tried ?? "—"}</td><td className="num">{r.bypasses || 0}</td>
                      <td className="num">{r.false_positives || 0}</td><td className="num">{r.failures || 0}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </>
        )}
      </aside>
    </div>
  );
}
