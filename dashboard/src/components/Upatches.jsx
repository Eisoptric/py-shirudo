import { useLang } from "../i18n.jsx";
import { short } from "../api.js";
import Badge from "./Badge.jsx";
import { PartialBadge } from "./Coverage.jsx";

export default function Upatches({ tree, soakCalls, soakBy, now, onOpen, onAct, busy }) {
  const { t, span } = useLang();
  if (!tree.upatches.length) return <p className="empty">{t("no_upatches")}</p>;
  return (
    <table className="table">
      <thead>
        <tr><th>{t("col_upatch")}</th><th>{t("col_target")}</th><th>{t("col_mode")}</th>
          <th className="num">{t("col_hosts")}</th><th className="num">{t("col_hits")}</th>
          <th>{t("col_soak")}</th><th></th></tr>
      </thead>
      <tbody>
        {tree.upatches.map((u) => (
          <tr key={u.id}>
            <td><button className="link" onClick={() => onOpen(u.id)}>{short(u.id)}</button>
              <div className="sub">{u.fixes.filter((f) => f.startsWith("CVE")).join(" ") || u.fixes[0]}</div></td>
            <td><code>{u.target}</code></td>
            <td><Badge tone={u.mode === "enforce" ? "bad" : "wait"}>{t(u.mode === "enforce" ? "mode_enforce" : "mode_observe")}</Badge>{" "}
              <PartialBadge partial={u.partial} />
              {u.not_loaded.length > 0 && <Badge tone="warn">{u.not_loaded.join(", ")}</Badge>}</td>
            <td className="num">{u.loaded_on}</td>
            <td className="num">{u.hits > 0 ? <b>{u.hits}</b> : 0}</td>
            <td>{u.mode === "observe"
              ? u.held ? <><Badge tone="warn">{t("held")}</Badge><div className="sub wide">{u.held.hits > 0 && t("held_hits", { n: u.held.hits })}{u.held.faults > 0 && t("held_faults", { n: u.held.faults })}{t("held_look")}</div></>
              : (u.enforce_at ? <>{soakBy === "time" ? t("enforce_time", { t: span(Math.max(0, u.enforce_at - now)) }) : t("enforce_calls", { n: u.calls, of: soakCalls })}
                {soakBy === "both" && u.enforce_at > now && <div className="sub">{t("enforce_in", { t: span(u.enforce_at - now) })}</div>}
                {soakBy === "time" && <div className={u.calls ? "sub" : "sub wide warn-text"}>{t(u.calls ? "enforce_seen" : "enforce_untested", { n: u.calls })}</div>}</>
                : t(u.enforces_by_itself ? "enforce_unseen" : "enforce_manual"))
              : "—"}</td>
            <td className="actions">
              {u.mode === "observe" &&
                <button disabled={busy} onClick={() => onAct(u.id, "promote")}>{t("promote")}</button>}
              {u.held &&
                <button className="quiet" disabled={busy} onClick={() => onAct(u.id, "resume")}>{t("resume")}</button>}
              <button className="quiet" disabled={busy} onClick={() => onAct(u.id, "withdraw")}>{t("withdraw")}</button>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
