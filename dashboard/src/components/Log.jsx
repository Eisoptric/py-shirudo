import { useEffect, useRef } from "react";
import { useLang } from "../i18n.jsx";

export default function Log({ lines }) {
  const { t, clock } = useLang();
  const box = useRef(null);
  useEffect(() => { if (box.current) box.current.scrollTop = box.current.scrollHeight; }, [lines.length]);
  return (
    <pre className="log" ref={box}>
      {lines.map((l, i) => <div key={i}><span className="feed-time">{clock(l.ts)}</span> {l.line}</div>)}
      {!lines.length && t("no_log")}
    </pre>
  );
}
