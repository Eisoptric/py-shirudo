import { useState } from "react";
import { HELP } from "../help.js";
import { useLang } from "../i18n.jsx";

const ORDER = ["start", "flow", "read", "status", "use", "operate", "limits", "about"];

function Block({ block, vars }) {
  const [kind, body] = block;
  const fill = (text) => Object.entries(vars).reduce((s, [k, v]) => s.replaceAll(`{${k}}`, v), text);
  if (kind === "h") return <h3>{body}</h3>;
  if (kind === "p") return <p>{fill(body)}</p>;
  if (kind === "code") return <pre className="code">{fill(body)}</pre>;
  if (kind === "ul") return <ul>{body.map((item, i) => <li key={i}>{item}</li>)}</ul>;
  if (kind === "ol") return <ol>{body.map((item, i) => <li key={i}>{item}</li>)}</ol>;
  if (kind === "dl") {
    return (
      <dl>{body.map(([term, meaning]) => (
        <div key={term}><dt>{term}</dt><dd>{meaning}</dd></div>
      ))}</dl>
    );
  }
  return null;
}

// Everything a newcomer needs, in the page itself: what this is, how it
// works, how to read each panel, what each status means, how to add a
// service, and the facts of this particular operator.
export default function Help({ state, onClose }) {
  const { lang, span } = useLang();
  const [tab, setTab] = useState("start");
  const text = HELP[lang] || HELP.en;
  const { operator, settings, tree } = state;
  const origin = window.location.origin;
  const vars = { tree: `${origin}/tree` };
  const a = text.about;
  const facts = [
    [a.version, `pyshirudo ${operator.version}`],
    [a.url, origin],
    [a.tree, `${origin}/tree`],
    [a.key, tree.signed ? operator.key : a.unsigned],
    [a.data, operator.data],
    [a.pid, operator.pid],
    [a.model, `${settings.model} (${settings.backend})`],
    [a.interval, span(operator.interval)],
    [a.soak, operator.soak == null ? a.never : a.soak_is[operator.soak_by](span(operator.soak), operator.soak_calls)],
    [a.jobs, operator.jobs || a.unlimited],
    [a.budget, operator.budget || a.unlimited],
  ];
  return (
    <div className="drawer-wrap" onClick={onClose}>
      <aside className="drawer help" onClick={(e) => e.stopPropagation()} role="dialog" aria-label={text.title}>
        <header>
          <h2>{text.title}</h2>
          <button className="quiet" onClick={onClose}>✕</button>
        </header>
        <div className="help-body">
          <nav className="help-nav">
            {ORDER.map((key) => (
              <button key={key} className={tab === key ? "on" : ""} onClick={() => setTab(key)}>
                {text.tabs[key]}
              </button>
            ))}
          </nav>
          <article className="help-text">
            <h3 className="help-title">{text.tabs[tab]}</h3>
            {tab === "about" ? (
              <>
                <dl>{facts.map(([term, value]) => (
                  <div key={term}><dt>{term}</dt><dd><code>{String(value)}</code></dd></div>
                ))}</dl>
                <h3>{a.docs}</h3>
                <p>{a.docsText}</p>
              </>
            ) : text[tab].map((block, i) => <Block key={i} block={block} vars={vars} />)}
          </article>
        </div>
      </aside>
    </div>
  );
}
