import { useLang } from "../i18n.jsx";
import { short } from "../api.js";
import { EVENT_TONE } from "../tones.js";
import Badge from "./Badge.jsx";

export default function Events({ events }) {
  const { t, clock } = useLang();
  if (!events.length) return <p className="empty">{t("no_events")}</p>;
  return (
    <ul className="feed">
      {events.map((e, i) => {
        const kind = { label: t(`e_${e.event}`).replace(/^e_/, ""), tone: EVENT_TONE[e.event] || "idle" };
        return (
          <li key={`${e.host}-${e.pid}-${e.seq}-${i}`}>
            <span className="feed-time">{clock(e.ts)}</span>
            <Badge tone={kind.tone}>{kind.label}</Badge>
            <span className="feed-text">
              {e.id ? short(e.id) : ""} {e.reason || e.detail || (e.generation ? t("gen_n", { n: e.generation }) : "")}
            </span>
            <span className="sub">{e.host}</span>
          </li>
        );
      })}
    </ul>
  );
}
