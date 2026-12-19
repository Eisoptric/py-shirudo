import { useLang } from "../i18n.jsx";

// A microservice runs as many copies. They are shown as one service, with
// how many of its copies are reporting.
export default function Targets({ targets, now }) {
  const { t, span } = useLang();
  if (!targets.length) return <p className="empty">{t("no_targets")}</p>;
  const services = {};
  for (const target of targets) {
    const key = `${target.service}@${target.version || ""}`;
    (services[key] ||= { service: target.service, version: target.version, copies: [] }).copies.push(target);
  }
  return Object.entries(services).map(([key, s]) => {
    const online = s.copies.filter((c) => c.online);
    const shown = online[0] || s.copies[0];
    const seen = Math.max(...s.copies.map((c) => c.last_seen));
    return (
      <div className="target" key={key}>
        <div className="target-head">
          <span className={online.length ? "dot on" : "dot"} />
          <b>{s.service}</b>
          <span className="sub">{s.version ? `${s.version} · ` : ""}Python {shown.python}</span>
          <span className="target-seen">
            {online.length ? t("reported_ago", { t: span(now - seen) }) : t("host_offline")}
          </span>
        </div>
        <div className="target-facts">
          <span><b>{online.length}</b>/{s.copies.length} {t("copies_online")}</span>
          <span><b>{shown.packages_loaded}</b>/{shown.packages_total} {t("pkgs_loaded")}</span>
          <span><b>{shown.upatches.filter((u) => u.mode === "enforce").length}</b> {t("mode_enforce")}</span>
          <span><b>{shown.upatches.filter((u) => u.mode === "observe").length}</b> {t("mode_observe")}</span>
          <span>{t("generation", { n: shown.generation ?? "—" })}</span>
          <span title={t("source_hint")}>{shown.source ? t("source_sent") : t("source_not_sent")}</span>
        </div>
      </div>
    );
  });
}
