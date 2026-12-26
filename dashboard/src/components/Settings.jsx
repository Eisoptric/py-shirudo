import { useState } from "react";
import { useLang } from "../i18n.jsx";
import { post } from "../api.js";
import ClaudeCode from "./ClaudeCode.jsx";

export default function Settings({ current, keys, signer, onClose, onSaved }) {
  const { t } = useLang();
  const [form, setForm] = useState({
    backend: current.backend, endpoint: current.endpoint || "https://api.openai.com/v1",
    model: current.model, api_key: "", clear_key: false,
    jobs: String(current.jobs ?? 0), budget_calls: String(current.budget_calls ?? 0),
    every_minutes: String(Math.round((current.every ?? 1800) / 60)),
    observe_minutes: (current.promote_after ?? -1) < 0 ? "15" : String(Math.round(current.promote_after / 60)),
    promote_by: (current.promote_after ?? -1) < 0 ? "person" : current.promote_by || "both",
    promote_calls: String(current.promote_calls ?? 300),
    notify_url: "", clear_notify: false,
    effort: current.effort || "medium",
  });
  const [targetText, setTargetText] = useState(null);
  const [status, setStatus] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const openai = form.backend === "openai";

  const save = async () => {
    setBusy(true);
    const whole = (text) => (/^\d+$/.test(text.trim()) ? Number(text.trim()) : text);
    const minutes = (text) => (/^\d+$/.test(text.trim()) ? Number(text.trim()) * 60 : text);
    const body = { backend: form.backend, model: form.model, effort: form.effort,
      jobs: whole(form.jobs || "0"), budget_calls: whole(form.budget_calls || "0"),
      every: minutes(form.every_minutes || "30"),
      // -1: a upatch stays in observe mode until a person promotes it.
      promote_after: form.promote_by === "person" ? -1 : minutes(form.observe_minutes || "15"),
      ...(form.promote_by === "person" ? {} : { promote_by: form.promote_by }),
      promote_calls: whole(form.promote_calls || "300") };
    if (form.clear_notify) body.clear_notify = true;
    else if (form.notify_url.trim()) body.notify_url = form.notify_url;
    if (openai) {
      body.endpoint = form.endpoint;
      if (form.clear_key) body.clear_key = true;
      else if (form.api_key) body.api_key = form.api_key;
    }
    const answer = await post("/api/settings", body).catch(() => ({ ok: false, message: t("request_failed") }));
    setBusy(false);
    setStatus(answer.ok ? { tone: "good", text: t("saved") } : { tone: "bad", text: answer.message });
    if (answer.ok) { setForm({ ...form, api_key: "", clear_key: false, notify_url: "", clear_notify: false }); onSaved(); }
    return answer.ok;
  };
  const testNotice = async () => {
    if (!(await save())) return;
    setBusy(true);
    const answer = await post("/api/notices/test").catch(() => ({ ok: false, message: t("request_failed") }));
    setBusy(false);
    setStatus({ tone: answer.ok ? "good" : "bad", text: t(answer.ok ? "notify_ok" : "notify_fail", { m: answer.message }) });
  };
  const showTarget = async () => {
    const answer = await post("/api/target-settings").catch(() => ({ ok: false }));
    setTargetText(answer.ok ? answer.text : t("request_failed"));
  };
  const replaceKey = async () => {
    if (!window.confirm(t("keys_confirm"))) return;
    setBusy(true);
    const answer = await post("/api/keys/replace").catch(() => ({ ok: false, message: t("request_failed") }));
    setBusy(false);
    setStatus({ tone: answer.ok ? "good" : "bad", text: t(answer.ok ? "keys_done" : "keys_failed", { m: answer.message }) });
    if (answer.ok) { setTargetText(null); onSaved(); }
  };
  const startOver = async () => {
    if (!window.confirm(t("start_over_confirm"))) return;
    setBusy(true);
    const answer = await post("/api/start-over").catch(() => ({ ok: false, message: t("request_failed") }));
    setBusy(false);
    setStatus({ tone: answer.ok ? "good" : "bad", text: answer.message });
    if (answer.ok) onSaved();
  };
  const test = async () => {
    if (!(await save())) return;
    setBusy(true); setStatus({ tone: "wait", text: t("testing") });
    const answer = await post("/api/settings/test").catch(() => ({ ok: false, message: t("request_failed") }));
    setBusy(false);
    setStatus({ tone: answer.ok ? "good" : "bad", text: t(answer.ok ? "test_ok" : "test_fail", { m: answer.message }) });
  };

  return (
    <div className="drawer-wrap" onClick={onClose}>
      <aside className="drawer narrow" onClick={(e) => e.stopPropagation()}>
        <header>
          <div><h2>{t("set_title")}</h2><p className="muted">{t("set_intro")}</p></div>
          <button className="quiet" onClick={onClose}>{t("close")}</button>
        </header>
        <ClaudeCode status={current.claude_code} onChanged={onSaved} />
        <form className="form" onSubmit={(e) => { e.preventDefault(); save(); }} autoComplete="off">
          <label>{t("set_provider")}
            <select value={form.backend} onChange={set("backend")}>
              <option value="claude-code">{t("p_claude_code")}</option>
              <option value="openai">{t("p_openai")}</option>
              <option value="api">{t("p_api")}</option>
            </select>
          </label>
          {openai && (
            <>
              <label>{t("set_endpoint")}
                <input value={form.endpoint} onChange={(e) => setForm({ ...form, endpoint: e.target.value, api_key: "" })} placeholder="https://api.openai.com/v1"
                  spellCheck="false" inputMode="url" />
                <small>{t("set_endpoint_hint")}</small>
              </label>
              <label>{t("set_key")}
                <input type="password" value={form.api_key} onChange={set("api_key")} disabled={form.clear_key}
                  autoComplete="new-password" spellCheck="false"
                  placeholder={current.key_set ? "••••••••" + current.key_hint : "sk-…"} />
                <small>{current.key_set ? t("set_key_set", { h: current.key_hint || "••••" }) : t("set_key_unset")}
                  {" "}{t("set_key_hint")}</small>
              </label>
              {current.key_set && (
                <label className="check"><input type="checkbox" checked={form.clear_key} onChange={set("clear_key")} />
                  {t("set_clear_key")}</label>
              )}
            </>
          )}
          <label>{t("set_model")}
            <input value={form.model} onChange={set("model")} spellCheck="false" />
          </label>
          <fieldset className="limits">
            <legend>{t("set_pipeline")}</legend>
            <label>{t("set_jobs")}
              <input value={form.jobs} onChange={set("jobs")} inputMode="numeric" />
              <small>{t("set_jobs_hint")}</small>
            </label>
            <label>{t("set_budget")}
              <input value={form.budget_calls} onChange={set("budget_calls")} inputMode="numeric" />
              <small>{t("set_budget_hint")}</small>
            </label>
            <label>{t("set_every")}
              <input value={form.every_minutes} onChange={set("every_minutes")} inputMode="numeric" />
              <small>{t("set_every_hint")}</small>
            </label>
            <label>{t("set_by")}
              <select name="promote_by" value={form.promote_by} onChange={set("promote_by")}>
                {["both", "calls", "time", "person"].map((by) => <option key={by} value={by}>{t(`by_${by}`)}</option>)}
              </select>
              <small className={form.promote_by === "time" ? "warn-text" : ""}>{t(`by_${form.promote_by}_hint`)}</small>
            </label>
            {["both", "time"].includes(form.promote_by) && <label>{t("set_observe")}
              <input name="observe_minutes" value={form.observe_minutes} onChange={set("observe_minutes")} inputMode="numeric" />
              <small>{t("set_observe_hint")}</small>
            </label>}
            {["both", "calls"].includes(form.promote_by) && <label>{t("set_calls")}
              <input name="promote_calls" value={form.promote_calls} onChange={set("promote_calls")} inputMode="numeric" />
              <small>{t("set_calls_hint")}</small>
            </label>}
            <label>{t("set_effort")}
              <select value={form.effort} onChange={set("effort")}>
                {(current.efforts || ["low", "medium", "high"]).map((name) => <option key={name}>{name}</option>)}
              </select>
              <small>{t("set_effort_hint")}</small>
            </label>
          </fieldset>
          <fieldset className="limits">
            <legend>{t("notify_title")}</legend>
            <label>{t("notify_url")}
              <input type="password" name="notify" value={form.notify_url} onChange={set("notify_url")} disabled={form.clear_notify}
                autoComplete="new-password" spellCheck="false" placeholder={current.notify_host ? `https://${current.notify_host}/…` : "https://…"} />
              <small>{t("notify_hint")}</small>
            </label>
            {current.notify_host && (
              <label className="check"><input type="checkbox" checked={form.clear_notify} onChange={set("clear_notify")} />
                {t("notify_clear")}</label>
            )}
            <div className="form-actions"><button type="button" disabled={busy} onClick={testNotice}>{t("notify_test")}</button></div>
          </fieldset>
          <div className="form-actions">
            <button type="submit" className="primary" disabled={busy}>{t("save")}</button>
            <button type="button" disabled={busy} onClick={test}>{t("test")}</button>
          </div>
          <small>{t("set_test_note")}</small>
          {status && <div className={`form-status ${status.tone}`}>{status.text}</div>}
          <fieldset className="limits">
            <legend>{t("target_title")}</legend>
            <small>{t("target_hint")}</small>
            {targetText === null
              ? <div className="form-actions"><button type="button" onClick={showTarget}>{t("target_show")}</button></div>
              : <textarea readOnly rows={5} value={targetText} spellCheck="false" onFocus={(e) => e.target.select()} />}
          </fieldset>
          {keys && signer && (
            <fieldset className="limits">
              <legend>{t("keys_title")}</legend>
              <small>{t("keys_now", { s: signer, e: keys.epoch })}</small>
              <small>{t(!keys.separate ? "keys_single" : keys.root_here ? "keys_root_here" : "keys_root_away")}</small>
              <div className="form-actions">
                <button type="button" disabled={busy || !keys.can_replace} onClick={replaceKey}>{t("keys_replace")}</button>
              </div>
            </fieldset>
          )}
          <fieldset className="limits">
            <legend>{t("start_over_title")}</legend>
            <small>{t("start_over_hint")}</small>
            <div className="form-actions">
              <button type="button" className="danger" disabled={busy} onClick={startOver}>{t("start_over")}</button>
            </div>
          </fieldset>
        </form>
      </aside>
    </div>
  );
}
