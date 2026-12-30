import { useLang } from "../i18n.jsx";
import { short } from "../api.js";
import Badge from "./Badge.jsx";

const TONE = { held: "warn", broken: "bad", refusing: "wait", withdrawn: "bad", failing: "warn", faults: "warn", copy: "bad", key: "good", untested: "warn" };

export default function Notices({ notices, sending }) {
  const { t, clock } = useLang();
  if (!notices.length) return <p className="empty">{t("no_notices")}</p>;
  const delivery = (n) => (n.sent ? t("n_sent") : !n.send ? t("n_kept")
    : n.exhausted ? t("n_exhausted", { e: n.error })
    : !sending ? t("n_paused") : n.error ? t("n_failed", { e: n.error }) : t("n_waiting"));
  return (
    <ul className="feed">
      {notices.map((n) => (
        <li key={`${n.id}-${n.at}`}>
          <span className="feed-time">{clock(n.at)}</span>
          <Badge tone={TONE[n.kind] || "idle"}>{t(`n_${n.kind}`)}</Badge>
          <span className="feed-text">{n.upatch ? short(n.upatch) : ""} {t(`n_${n.kind}_text`, n.facts)}</span>
          <span className="sub">{delivery(n)}</span>
        </li>
      ))}
    </ul>
  );
}
