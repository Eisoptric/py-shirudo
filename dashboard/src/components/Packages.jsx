import { useState } from "react";
import { useLang } from "../i18n.jsx";
import Badge from "./Badge.jsx";

// The dependency chain the targets report, with what is known about each
// package: how many advisories match, and what stands in front of them.
export default function Packages({ packages }) {
  const { t } = useLang();
  const [all, setAll] = useState(false);
  if (!packages.length) return <p className="empty">{t("no_packages")}</p>;
  const affected = packages.filter((p) => p.advisories > 0);
  const shown = all ? packages : affected;
  return (
    <>
      <div className="filters">
        <button className={all ? "chip" : "chip on"} onClick={() => setAll(false)}>
          {t("pk_affected")} {affected.length}
        </button>
        <button className={all ? "chip on" : "chip"} onClick={() => setAll(true)}>
          {t("all")} {packages.length}
        </button>
      </div>
      <div className="scroll short">
        <table className="table">
          <thead>
            <tr><th>{t("col_package")}</th><th>{t("pk_version")}</th><th>{t("pk_use")}</th>
              <th className="num">{t("flow_advisories")}</th><th className="num">{t("mode_enforce")}</th>
              <th className="num">{t("mode_observe")}</th><th className="num">{t("pk_open")}</th>
              <th className="num">{t("pk_none")}</th><th>{t("pk_fix")}</th></tr>
          </thead>
          <tbody>
            {shown.map((p) => (
              <tr key={`${p.name}@${p.version}`}>
                <td><b>{p.name}</b></td>
                <td><code>{p.version}</code></td>
                <td>{p.loaded
                  ? <Badge tone="good">{t("pk_modules", { n: p.modules })}</Badge>
                  : <Badge tone="idle">{t("pk_unused")}</Badge>}</td>
                <td className="num">{p.advisories || "—"}</td>
                <td className="num">{p.enforcing || "—"}</td>
                <td className="num">{p.observing || "—"}</td>
                <td className="num">{p.open || "—"}</td>
                <td className="num">{p.no_upatch || "—"}</td>
                <td>{p.fix ? <code>{p.fix}</code> : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
