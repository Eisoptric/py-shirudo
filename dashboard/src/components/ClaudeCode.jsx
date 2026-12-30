import { Card, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { useState } from "react";
import { useLang } from "../i18n.jsx";
import { failureText, post } from "../api.js";
import Icon from "./Icon";
import Badge from "./Badge.jsx";

export default function ClaudeCode({ status, onChanged }) {
  const { t, lang } = useLang();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(null);
  const act = async (action) => {
    setBusy(true);
    const answer = await post(`/api/claude/${action}`).catch(() => ({
      ok: false,
      message: t("request_failed"),
    }));
    setBusy(false);
    setMessage(answer.ok ? null : failureText(t, answer));
    onChanged();
  };
  const expires = status.expires
    ? new Date(status.expires).toLocaleDateString(lang === "zh" ? "zh-TW" : "en-GB")
    : null;
  return (
    <Card className="panel pref-section cc">
      <CardTitle>
        <Icon name="terminal" />
        {t("cc_title")}
      </CardTitle>
      {!status.available ? (
        <p className="muted">{t("cc_missing")}</p>
      ) : (
        <>
          <div className="cc-status">
            <Badge tone={status.logged_in ? "good" : "warn"}>
              {t(status.logged_in ? "cc_in" : "cc_out")}
            </Badge>
            <Badge tone={status.enabled ? "good" : "idle"}>
              {t(status.enabled ? "cc_enabled" : "cc_disabled")}
            </Badge>
            {status.logged_in && expires && <span className="muted">{t("cc_expires", { d: expires })}</span>}
          </div>
          <div className="form-actions">
            <Button
              variant="outline"
              type="button"
              disabled={busy || status.login_running}
              onClick={() => act("login")}
            >
              {t(status.logged_in ? "cc_relogin" : "cc_login")}
            </Button>
            {status.enabled ? (
              <Button variant="outline" type="button" disabled={busy} onClick={() => act("disable")}>
                {t("cc_disable")}
              </Button>
            ) : (
              <Button type="button" className="primary" disabled={busy} onClick={() => act("enable")}>
                {t("cc_enable")}
              </Button>
            )}
          </div>
          {status.login_running && (
            <div className="form-status wait">
              {t("cc_login_running")}
              {status.login_url && (
                <>
                  {" "}
                  <a href={status.login_url} target="_blank" rel="noreferrer">
                    {t("cc_login_link")}
                  </a>
                </>
              )}
            </div>
          )}
          {message && <div className="form-status bad">{message}</div>}
        </>
      )}
      <small className="muted">{t("cc_note")}</small>
    </Card>
  );
}
