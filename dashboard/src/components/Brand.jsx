import { BRAND } from "../i18n.jsx";

export default function Brand({ compact = false }) {
  return (
    <span className={compact ? "wordmark mark-only" : "wordmark"}>
      <img
        src={compact ? "/depend-shirudo.svg" : "/dependa-shirudo.svg"}
        width={compact ? 60 : 340}
        height="68"
        alt=""
      />
      <span className="sr-only">{BRAND}</span>
    </span>
  );
}
