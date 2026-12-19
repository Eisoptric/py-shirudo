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
        <table className="table">
          <thead>
            <tr><th>{t("ps_when")}</th><th>{t("ps_took")}</th><th className="num">{t("ps_calls")}</th>
              <th className="num">{t("ps_in")}</th><th className="num">{t("ps_out")}</th>
              <th>{t("col_outcome")}</th></tr>
          </thead>
          <tbody>
            {passes.map((p) => (
              <tr key={p.started}>
                <td>{clock(p.started)}</td>
                <td>{span(p.finished - p.started)}</td>
                <td className="num">{p.calls}</td>
                <td className="num">{compact(p.input_tokens)}</td>
                <td className="num">{compact(p.output_tokens)}</td>
                <td className="sub wide">
                  {Object.entries(p.counts).filter(([k]) => k !== "target_not_loaded" && k !== "not_reachable")
                    .map(([k, n]) => `${n} ${t(`o_${k}`)}`).join(" · ") || "—"}
                  {p.stopped ? ` · ${t("ps_stopped")}` : ""}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
