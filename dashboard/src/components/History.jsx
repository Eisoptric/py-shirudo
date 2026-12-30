import { short } from "../api.js";
import { useLang } from "../i18n.jsx";
import Badge from "./Badge.jsx";

const TONE = { staged: "wait", published: "good", enforced: "good", withdrawn: "idle" };

// Every change the tree went through, newest first. The tree is append-only:
// this is its whole record.
export default function History({ history, generation }) {
  const { t } = useLang();
  if (!history.length) return <p className="empty">{t("no_history")}</p>;
  return (
    <ul className="feed">
      {history.map((h) => (
        <li key={h.seq}>
          <span className="feed-time">#{h.seq}</span>
          <Badge tone={TONE[h.kind]}>{t(`h_${h.kind}`)}</Badge>
          <span className="feed-text">{short(h.id)}</span>
        </li>
      ))}
    </ul>
  );
}
