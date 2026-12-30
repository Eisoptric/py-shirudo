import { Button } from "@/components/ui/button";
import { useLang } from "../i18n.jsx";

// A microservice runs as many copies. They are shown as one service, with
// how many of its copies are reporting.
export default function Targets({ targets, now, compact, onSelect }) {
  const { t, span } = useLang();
  if (!targets.length) return <p className="empty">{t("no_targets")}</p>;
  const services = {};
  for (const target of targets) {
    const key = `${target.service}@${target.version || ""}`;
    (services[key] ||= { service: target.service, version: target.version, copies: [] }).copies.push(target);
  }
  const rows = Object.entries(services);
  return (compact ? rows.slice(0, 5) : rows).map(([key, s]) => {
    const online = s.copies.filter((c) => c.online);
    const shown = online[0] || s.copies[0];
    const seen = Math.max(...s.copies.map((c) => c.last_seen));
    return (
      <div className="target" key={key}>
        <div className="target-head">
          <span className={online.length ? "dot on" : "dot"} />
          <b>{s.service}</b>
          <span className="sub">{s.version ? `${s.version} · ` : ""}{shown.language || `Python ${shown.python}`}</span>
          <span className="target-seen">
            {online.length ? t("reported_ago", { t: span(now - seen) }) : t("host_offline")}
          </span>
        </div>
        <div className="target-facts">
          <span><b>{online.length}</b>/{s.copies.length} {t("copies_online")}</span>
          {shown.inventory_only && <>
            <span>{t("inv_only")}</span>
            {online.length > 0 && <span>{t("inv_count", { n: shown.packages_total })}</span>}
          </>}
          {!compact && !shown.inventory_only && <>
            <span><b>{shown.packages_loaded}</b>/{shown.packages_total} {t("pkgs_loaded")}</span>
            <span><b>{shown.upatches.filter((u) => u.mode === "enforce").length}</b> {t("mode_enforce")}</span>
            <span><b>{shown.upatches.filter((u) => u.mode === "observe").length}</b> {t("mode_observe")}</span>
            <span>{t("generation", { n: shown.generation ?? "—" })}</span>
            <span title={t("source_hint")}>{shown.source ? t("source_sent") : t("source_not_sent")}</span>
          </>}
        </div>
        {onSelect && <div className="copies">
          {s.copies.map((copy) => (
            <Button variant="outline" className="copy" key={copy.instance} onClick={() => {
              onSelect(copy.instance);
              window.location.hash = "/dependencies";
            }}>
              <span className={copy.online ? "dot on" : "dot"} />
              <code>{copy.inventory_only ? copy.instance.split(".").at(-1) : copy.instance}</code>
              <span>{copy.online ? t("reported_ago", { t: span(now - copy.last_seen) }) : t("host_offline")}</span>
              <span className="inspect">{t(copy.inventory_only ? "inv_view" : "inspect")} ›</span>
            </Button>
          ))}
        </div>}
      </div>
    );
  });
}
