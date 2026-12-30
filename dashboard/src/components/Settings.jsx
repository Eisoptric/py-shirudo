import { Card, CardTitle } from "@/components/ui/card";
import { Alert, AlertDescription } from "@/components/ui/alert";
import Icon from "./Icon";
import { useConfirmation } from "@/components/shell/ConfirmAction";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import { useState } from "react";
import { useLang } from "../i18n.jsx";
import { failureText, post } from "../api.js";
import ClaudeCode from "./ClaudeCode.jsx";

export default function Settings({ current, keys, signer, onSaved }) {
  const { t } = useLang();
  // An already running older operator may serve the updated static assets.
  const { ask, confirmation } = useConfirmation();
  const hasGates = current.promote_by != null;
  const choices = hasGates ? ["both", "calls", "time", "person"] : ["time", "person"];
  const [form, setForm] = useState({
    backend: current.backend,
    endpoint: current.endpoint || "https://api.openai.com/v1",
    model: current.model,
    api_key: "",
    clear_key: false,
    jobs: String(current.jobs ?? 0),
    budget_calls: String(current.budget_calls ?? 0),
    every_minutes: String(Math.round((current.every ?? 1800) / 60)),
    observe_minutes:
      (current.promote_after ?? -1) < 0 ? "15" : String(Math.round(current.promote_after / 60)),
    promote_by: (current.promote_after ?? -1) < 0 ? "person" : current.promote_by || "time",
    promote_calls: String(current.promote_calls ?? 300),
    notify_url: "",
    clear_notify: false,
    effort: current.effort || "medium",
  });
  const [targetText, setTargetText] = useState(null);
  const [status, setStatus] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.value });
  const openai = form.backend === "openai";

  const save = async () => {
    setBusy(true);
    const whole = (text) => (/^\d+$/.test(text.trim()) ? Number(text.trim()) : text);
    const minutes = (text) => (/^\d+$/.test(text.trim()) ? Number(text.trim()) * 60 : text);
    const body = {
      backend: form.backend,
      model: form.model,
      effort: form.effort,
      jobs: whole(form.jobs || "0"),
      budget_calls: whole(form.budget_calls || "0"),
      every: minutes(form.every_minutes || "30"),
      // -1: a upatch stays in observe mode until a person promotes it.
      promote_after: form.promote_by === "person" ? -1 : minutes(form.observe_minutes || "15"),
      ...(form.promote_by === "person" ? {} : { promote_by: form.promote_by }),
      promote_calls: whole(form.promote_calls || "300"),
    };
    if (form.clear_notify) body.clear_notify = true;
    else if (form.notify_url.trim()) body.notify_url = form.notify_url;
    if (openai) {
      body.endpoint = form.endpoint;
      if (form.clear_key) body.clear_key = true;
      else if (form.api_key) body.api_key = form.api_key;
    }
    const answer = await post("/api/settings", body).catch(() => ({
      ok: false,
      message: t("request_failed"),
    }));
    setBusy(false);
    setStatus(answer.ok ? { tone: "good", text: t("saved") } : { tone: "bad", text: failureText(t, answer) });
    if (answer.ok) {
      setForm({ ...form, api_key: "", clear_key: false, notify_url: "", clear_notify: false });
      onSaved();
    }
    return answer.ok;
  };
  const testNotice = async () => {
    if (!(await save())) return;
    setBusy(true);
    const answer = await post("/api/notices/test").catch(() => ({ ok: false, message: t("request_failed") }));
    setBusy(false);
    setStatus({
      tone: answer.ok ? "good" : "bad",
      text: t(answer.ok ? "notify_ok" : "notify_fail", { m: answer.ok ? answer.message : failureText(t, answer) }),
    });
  };
  const showTarget = async () => {
    const answer = await post("/api/target-settings").catch(() => ({ ok: false }));
    setTargetText(answer.ok ? answer.text : failureText(t, answer));
  };
  const replaceKey = async () => {
    if (!(await ask(t("keys_replace"), t("keys_confirm")))) return;
    setBusy(true);
    const answer = await post("/api/keys/replace").catch(() => ({ ok: false, message: t("request_failed") }));
    setBusy(false);
    setStatus({
      tone: answer.ok ? "good" : "bad",
      text: t(answer.ok ? "keys_done" : "keys_failed", { m: answer.ok ? answer.message : failureText(t, answer) }),
    });
    if (answer.ok) {
      setTargetText(null);
      onSaved();
    }
  };
  const startOver = async () => {
    if (!(await ask(t("start_over"), t("start_over_confirm")))) return;
    setBusy(true);
    const answer = await post("/api/start-over").catch(() => ({ ok: false, message: t("request_failed") }));
    setBusy(false);
    setStatus({ tone: answer.ok ? "good" : "bad", text: answer.ok ? answer.message : failureText(t, answer) });
    if (answer.ok) onSaved();
  };
  const test = async () => {
    if (!(await save())) return;
    setBusy(true);
    setStatus({ tone: "wait", text: t("testing") });
    const answer = await post("/api/settings/test").catch(() => ({
      ok: false,
      message: t("request_failed"),
    }));
    setBusy(false);
    setStatus({
      tone: answer.ok ? "good" : "bad",
      text: t(answer.ok ? "test_ok" : "test_fail", { m: answer.ok ? answer.message : failureText(t, answer) }),
    });
  };

  return (
    <div className="settings-layout">
      {confirmation}
      <form
        className="form preferences"
        onSubmit={(e) => {
          e.preventDefault();
          save();
        }}
        autoComplete="off"
      >
        <Card className="panel pref-section">
          <CardTitle>
            <Icon name="cpu" />
            {t("set_model_title")}
          </CardTitle>
          <div className="preference-fields">
            <Label>
              {t("set_provider")}
              <NativeSelect value={form.backend} onChange={set("backend")}>
                <NativeSelectOption value="claude-code">{t("p_claude_code")}</NativeSelectOption>
                <NativeSelectOption value="openai">{t("p_openai")}</NativeSelectOption>
                <NativeSelectOption value="api">{t("p_api")}</NativeSelectOption>
              </NativeSelect>
            </Label>
            {openai && (
              <>
                <Label className="full-field">
                  {t("set_endpoint")}
                  <Input
                    value={form.endpoint}
                    onChange={(e) => setForm({ ...form, endpoint: e.target.value, api_key: "" })}
                    placeholder="https://api.openai.com/v1"
                    spellCheck="false"
                    inputMode="url"
                  />
                  <small>{t("set_endpoint_hint")}</small>
                </Label>
                <Label className="full-field">
                  {t("set_key")}
                  <Input
                    type="password"
                    value={form.api_key}
                    onChange={set("api_key")}
                    disabled={form.clear_key}
                    autoComplete="new-password"
                    spellCheck="false"
                    placeholder={current.key_set ? "••••••••" + current.key_hint : "sk-…"}
                  />
                  <small>
                    {current.key_set
                      ? t("set_key_set", { h: current.key_hint || "••••" })
                      : t("set_key_unset")}{" "}
                    {t("set_key_hint")}
                  </small>
                </Label>
                {current.key_set && (
                  <Label className="check">
                    <Checkbox
                      checked={form.clear_key}
                      onCheckedChange={(value) => setForm((prev) => ({ ...prev, clear_key: value === true }))}
                    />
                    {t("set_clear_key")}
                  </Label>
                )}
              </>
            )}
            <Label>
              {t("set_model")}
              <Input value={form.model} onChange={set("model")} spellCheck="false" />
            </Label>
          </div>
        </Card>
        <Card className="panel pref-section">
          <CardTitle>
            <Icon name="pipeline" />
            {t("set_pipeline")}
          </CardTitle>
          <div className="preference-fields">
            <Label>
              {t("set_jobs")}
              <Input value={form.jobs} onChange={set("jobs")} inputMode="numeric" />
              <small>{t("set_jobs_hint")}</small>
            </Label>
            <Label>
              {t("set_budget")}
              <Input value={form.budget_calls} onChange={set("budget_calls")} inputMode="numeric" />
              <small>{t("set_budget_hint")}</small>
            </Label>
            <Label>
              {t("set_every")}
              <Input value={form.every_minutes} onChange={set("every_minutes")} inputMode="numeric" />
              <small>{t("set_every_hint")}</small>
            </Label>
            <Label>
              {t("set_effort")}
              <NativeSelect value={form.effort} onChange={set("effort")}>
                {(current.efforts || ["low", "medium", "high"]).map((name) => (
                  <NativeSelectOption key={name}>{name}</NativeSelectOption>
                ))}
              </NativeSelect>
              <small>{t("set_effort_hint")}</small>
            </Label>
          </div>
        </Card>
        <Card className="panel pref-section">
          <CardTitle>
            <Icon name="shield" />
            {t("set_gate_title")}
          </CardTitle>
          <div className="preference-fields">
            <Label className="full-field">
              {t("set_by")}
              <NativeSelect name="promote_by" value={form.promote_by} onChange={set("promote_by")}>
                {choices.map((by) => (
                  <NativeSelectOption key={by} value={by}>
                    {t(`by_${by}`)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
              <small className={form.promote_by === "time" ? "warn-text" : ""}>
                {t(`by_${form.promote_by}_hint`)}
              </small>
            </Label>
            {["both", "time"].includes(form.promote_by) && (
              <Label>
                {t("set_observe")}
                <Input
                  name="observe_minutes"
                  value={form.observe_minutes}
                  onChange={set("observe_minutes")}
                  inputMode="numeric"
                />
                <small>{t("set_observe_hint")}</small>
              </Label>
            )}
            {["both", "calls"].includes(form.promote_by) && (
              <Label>
                {t("set_calls")}
                <Input
                  name="promote_calls"
                  value={form.promote_calls}
                  onChange={set("promote_calls")}
                  inputMode="numeric"
                />
                <small>{t("set_calls_hint")}</small>
              </Label>
            )}
          </div>
        </Card>
        {hasGates && (
          <Card className="panel pref-section">
            <CardTitle>
              <Icon name="bell" />
              {t("notify_title")}
            </CardTitle>
            <Label>
              {t("notify_url")}
              <Input
                type="password"
                name="notify"
                value={form.notify_url}
                onChange={set("notify_url")}
                disabled={form.clear_notify}
                autoComplete="new-password"
                spellCheck="false"
                placeholder={current.notify_host ? `https://${current.notify_host}/…` : "https://…"}
              />
              <small>{t("notify_hint")}</small>
            </Label>
            {current.notify_host && (
              <Label className="check">
                <Checkbox
                  checked={form.clear_notify}
                  onCheckedChange={(value) => setForm((prev) => ({ ...prev, clear_notify: value === true }))}
                />
                {t("notify_clear")}
              </Label>
            )}
            <div className="form-actions">
              <Button variant="outline" type="button" disabled={busy} onClick={testNotice}>
                {t("notify_test")}
              </Button>
            </div>
          </Card>
        )}
        <div className="preferences-save">
          {status && (
            <Alert role="status" className={`form-status ${status.tone}`}>
              <AlertDescription>{status.text}</AlertDescription>
            </Alert>
          )}
          <div className="form-actions">
            <Button type="submit" className="primary" disabled={busy}>
              {t("save")}
            </Button>
            <Button variant="outline" type="button" disabled={busy} onClick={test}>
              {t("test")}
            </Button>
          </div>
          <small>{t("set_test_note")}</small>
        </div>
      </form>
      <div className="preferences-side">
        <ClaudeCode status={current.claude_code} onChanged={onSaved} />
        <Card className="panel pref-section">
          <CardTitle>
            <Icon name="server" />
            {t("target_title")}
          </CardTitle>
          <small>{t("target_hint")}</small>
          {targetText === null ? (
            <div className="form-actions">
              <Button variant="outline" type="button" onClick={showTarget}>
                {t("target_show")}
              </Button>
            </div>
          ) : (
            <Textarea
              readOnly
              rows={5}
              value={targetText}
              spellCheck="false"
              onFocus={(e) => e.target.select()}
            />
          )}
        </Card>
        {keys && signer && (
          <Card className="panel pref-section">
            <CardTitle>
              <Icon name="key" />
              {t("keys_title")}
            </CardTitle>
            <small>{t("keys_now", { s: signer, e: keys.epoch })}</small>
            <small>
              {t(!keys.separate ? "keys_single" : keys.root_here ? "keys_root_here" : "keys_root_away")}
            </small>
            <div className="form-actions">
              <Button
                variant="outline"
                type="button"
                disabled={busy || !keys.can_replace}
                onClick={replaceKey}
              >
                {t("keys_replace")}
              </Button>
            </div>
          </Card>
        )}
        <Card className="panel pref-section danger-zone">
          <CardTitle>
            <Icon name="alert" />
            {t("start_over_title")}
          </CardTitle>
          <small>{t("start_over_hint")}</small>
          <div className="form-actions">
            <Button
              variant="destructive"
              type="button"
              className="danger"
              disabled={busy}
              onClick={startOver}
            >
              {t("start_over")}
            </Button>
          </div>
        </Card>
      </div>
    </div>
  );
}
