import { Card, CardTitle } from "@/components/ui/card";
import { Alert, AlertDescription } from "@/components/ui/alert";
import Icon from "./Icon";
import { Table, TableBody, TableRow, TableCell } from "@/components/ui/table";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import { useState } from "react";
import { useLang } from "../i18n.jsx";
import { failureText, post } from "../api.js";

// What a person does by hand: two audits that change nothing, and publishing
// a upatch they wrote themselves.
export default function Tools({ audits, onChanged }) {
  const { t } = useLang();
  const [status, setStatus] = useState(null);
  const [form, setForm] = useState({
    id: "",
    target: "",
    package: "",
    specifier: "",
    fixes: "",
    source: "",
    mode: "observe",
  });
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.value });

  const start = async (kind) => {
    const answer = await post(`/api/audits/${kind}/run`).catch(() => ({
      ok: false,
      message: t("request_failed"),
    }));
    setStatus({ tone: answer.ok ? "wait" : "bad", text: answer.ok ? t("audit_started") : failureText(t, answer) });
    onChanged();
  };
  const publish = async (e) => {
    e.preventDefault();
    const body = { ...form, fixes: form.fixes.split(/[\s,]+/).filter(Boolean) };
    const answer = await post("/api/upatches", body).catch(() => ({
      ok: false,
      message: t("request_failed"),
    }));
    setStatus({ tone: answer.ok ? "good" : "bad", text: answer.ok ? answer.message : failureText(t, answer) });
    if (answer.ok) {
      setForm({ ...form, id: "", source: "" });
      onChanged();
    }
  };

  const reach = audits?.reach || {};
  const neighbours = audits?.neighbours || {};
  const state = (audit) =>
    audit.running
      ? t("audit_running")
      : audit.finished
        ? new Date(audit.finished * 1000).toLocaleTimeString()
        : t("audit_never");

  return (
    <div className="tools-layout">
      {status && (
        <Alert role="status" className={`form-status ${status.tone}`}>
          <AlertDescription>{status.text}</AlertDescription>
        </Alert>
      )}

      <Card className="panel tool">
        <CardTitle>
          <Icon name="layers" />
          {t("audit_neighbours")}
        </CardTitle>
        <small>{t("audit_neighbours_hint")}</small>
        <div className="form-actions">
          <Button variant="outline" disabled={neighbours.running} onClick={() => start("neighbours")}>
            {t("audit_run")}
          </Button>
          <span className="sub">{state(neighbours)}</span>
        </div>
        {neighbours.result?.error && <div className="form-status bad">{neighbours.result.error}</div>}
        {neighbours.result && !neighbours.result.error && (
          <>
            <p>
              {t("audit_neighbours_result", {
                n: neighbours.result.at_fault.length,
                total: neighbours.result.checked,
              })}
            </p>
            {neighbours.result.at_fault.map((row) => (
              <div className="finding" key={row.upatch}>
                <b>{row.upatch}</b>{" "}
                <span className="sub">
                  {row.target} · {row.mode}
                </span>
                {row.changes.map((change) => (
                  <div className="sub" key={change.what}>
                    {change.count} × {change.what}: {change.detail}
                  </div>
                ))}
              </div>
            ))}
          </>
        )}
      </Card>

      <Card className="panel tool">
        <CardTitle>
          <Icon name="network" />
          {t("audit_reach")}
        </CardTitle>
        <small>{t("audit_reach_hint")}</small>
        <div className="form-actions">
          <Button variant="outline" disabled={reach.running} onClick={() => start("reach")}>
            {t("audit_run")}
          </Button>
          <span className="sub">{state(reach)}</span>
        </div>
        {reach.result?.error && <div className="form-status bad">{reach.result.error}</div>}
        {reach.result && !reach.result.error && (
          <>
            <p>
              {Object.entries(reach.result.counts)
                .map(([name, count]) => `${count} ${name}`)
                .join(" · ")}
              {" · "}
              {t("audit_reach_wasted", { n: reach.result.built_but_unreachable })}
            </p>
            <Table className="compact">
              <TableBody>
                {reach.result.rows
                  .filter((row) => row.verdict !== "module not loaded")
                  .map((row) => (
                    <TableRow key={row.advisory + row.target}>
                      <TableCell>{row.advisory}</TableCell>
                      <TableCell>{row.verdict}</TableCell>
                      <TableCell title={row.reason}>{row.entry || row.target}</TableCell>
                    </TableRow>
                  ))}
              </TableBody>
            </Table>
          </>
        )}
      </Card>

      <Card className="panel tool tool-editor">
        <CardTitle>
          <Icon name="terminal" />
          {t("manual_title")}
        </CardTitle>
        <small>{t("manual_hint")}</small>
        <form onSubmit={publish} className="form" autoComplete="off">
          <div className="preference-fields">
            <Label>
              {t("manual_id")}
              <Input value={form.id} onChange={set("id")} spellCheck="false" placeholder="my-fix-1" />
            </Label>
            <Label>
              {t("manual_target")}
              <Input
                value={form.target}
                onChange={set("target")}
                spellCheck="false"
                placeholder="package.module:function"
              />
            </Label>
            <Label>
              {t("manual_package")}
              <Input value={form.package} onChange={set("package")} spellCheck="false" placeholder="jinja2" />
            </Label>
            <Label>
              {t("manual_specifier")}
              <Input
                value={form.specifier}
                onChange={set("specifier")}
                spellCheck="false"
                placeholder="==3.1.2"
              />
            </Label>
            <Label>
              {t("manual_fixes")}
              <Input
                value={form.fixes}
                onChange={set("fixes")}
                spellCheck="false"
                placeholder="CVE-2026-0001"
              />
            </Label>
            <Label>
              {t("manual_mode")}
              <NativeSelect value={form.mode} onChange={set("mode")}>
                <NativeSelectOption value="observe">{t("mode_observe")}</NativeSelectOption>
                <NativeSelectOption value="enforce">{t("mode_enforce")}</NativeSelectOption>
              </NativeSelect>
            </Label>
          </div>
          <Label className="manual-source">
            {t("manual_source")}
            <Textarea
              rows={9}
              value={form.source}
              onChange={set("source")}
              spellCheck="false"
              placeholder={
                'def function(argument):\n    if bad(argument):\n        raise Blocked("why")\n    return original(argument)'
              }
            />
          </Label>
          <div className="form-actions">
            <Button type="submit" className="primary">
              {t("manual_publish")}
            </Button>
          </div>
        </form>
      </Card>
    </div>
  );
}
