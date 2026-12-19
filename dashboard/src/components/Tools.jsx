import { useState } from "react";
import { useLang } from "../i18n.jsx";
import { post } from "../api.js";

// What a person does by hand: two audits that change nothing, and publishing
// a upatch they wrote themselves.
export default function Tools({ audits, onClose, onChanged }) {
  const { t } = useLang();
  const [status, setStatus] = useState(null);
  const [form, setForm] = useState({ id: "", target: "", package: "", specifier: "", fixes: "", source: "", mode: "observe" });
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.value });

  const start = async (kind) => {
    const answer = await post(`/api/audits/${kind}/run`).catch(() => ({ ok: false, message: t("request_failed") }));
    setStatus({ tone: answer.ok ? "wait" : "bad", text: answer.ok ? t("audit_started") : answer.message });
    onChanged();
  };
  const publish = async (e) => {
    e.preventDefault();
    const body = { ...form, fixes: form.fixes.split(/[\s,]+/).filter(Boolean) };
    const answer = await post("/api/upatches", body).catch(() => ({ ok: false, message: t("request_failed") }));
    setStatus({ tone: answer.ok ? "good" : "bad", text: answer.message });
    if (answer.ok) { setForm({ ...form, id: "", source: "" }); onChanged(); }
  };

  const reach = audits?.reach || {};
  const neighbours = audits?.neighbours || {};
  const state = (audit) => (audit.running ? t("audit_running")
    : audit.finished ? new Date(audit.finished * 1000).toLocaleTimeString() : t("audit_never"));

  return (
    <div className="drawer-wrap" onClick={onClose}>
      <aside className="drawer narrow" onClick={(e) => e.stopPropagation()}>
        <header>
          <div><h2>{t("tools")}</h2></div>
          <button className="quiet" onClick={onClose}>{t("close")}</button>
        </header>
        {status && <div className={`form-status ${status.tone}`}>{status.text}</div>}

        <section className="tool">
          <h3>{t("audit_neighbours")}</h3>
          <small>{t("audit_neighbours_hint")}</small>
          <div className="form-actions">
            <button disabled={neighbours.running} onClick={() => start("neighbours")}>{t("audit_run")}</button>
            <span className="sub">{state(neighbours)}</span>
          </div>
          {neighbours.result?.error && <div className="form-status bad">{neighbours.result.error}</div>}
          {neighbours.result && !neighbours.result.error && (
            <>
              <p>{t("audit_neighbours_result", { n: neighbours.result.at_fault.length, total: neighbours.result.checked })}</p>
              {neighbours.result.at_fault.map((row) => (
                <div className="finding" key={row.upatch}>
                  <b>{row.upatch}</b> <span className="sub">{row.target} · {row.mode}</span>
                  {row.changes.map((change) => (
                    <div className="sub" key={change.what}>{change.count} × {change.what}: {change.detail}</div>
                  ))}
                </div>
              ))}
            </>
          )}
        </section>

        <section className="tool">
          <h3>{t("audit_reach")}</h3>
          <small>{t("audit_reach_hint")}</small>
          <div className="form-actions">
            <button disabled={reach.running} onClick={() => start("reach")}>{t("audit_run")}</button>
            <span className="sub">{state(reach)}</span>
          </div>
          {reach.result?.error && <div className="form-status bad">{reach.result.error}</div>}
          {reach.result && !reach.result.error && (
            <>
              <p>{Object.entries(reach.result.counts).map(([name, count]) => `${count} ${name}`).join(" · ")}
                {" · "}{t("audit_reach_wasted", { n: reach.result.built_but_unreachable })}</p>
              <table className="compact">
                <tbody>
                  {reach.result.rows.filter((row) => row.verdict !== "module not loaded").map((row) => (
                    <tr key={row.advisory + row.target}>
                      <td>{row.advisory}</td><td>{row.verdict}</td>
                      <td title={row.reason}>{row.entry || row.target}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
        </section>

        <section className="tool">
          <h3>{t("manual_title")}</h3>
          <small>{t("manual_hint")}</small>
          <form onSubmit={publish} className="form" autoComplete="off">
            <label>{t("manual_id")}<input value={form.id} onChange={set("id")} spellCheck="false" placeholder="my-fix-1" /></label>
            <label>{t("manual_target")}<input value={form.target} onChange={set("target")} spellCheck="false" placeholder="package.module:function" /></label>
            <label>{t("manual_package")}<input value={form.package} onChange={set("package")} spellCheck="false" placeholder="jinja2" /></label>
            <label>{t("manual_specifier")}<input value={form.specifier} onChange={set("specifier")} spellCheck="false" placeholder="==3.1.2" /></label>
            <label>{t("manual_fixes")}<input value={form.fixes} onChange={set("fixes")} spellCheck="false" placeholder="CVE-2026-0001" /></label>
            <label>{t("manual_mode")}
              <select value={form.mode} onChange={set("mode")}>
                <option value="observe">{t("mode_observe")}</option>
                <option value="enforce">{t("mode_enforce")}</option>
              </select>
            </label>
            <label>{t("manual_source")}
              <textarea rows={9} value={form.source} onChange={set("source")} spellCheck="false"
                placeholder={"def function(argument):\n    if bad(argument):\n        raise Blocked(\"why\")\n    return original(argument)"} />
            </label>
            <div className="form-actions"><button type="submit" className="primary">{t("manual_publish")}</button></div>
          </form>
        </section>
      </aside>
    </div>
  );
}
