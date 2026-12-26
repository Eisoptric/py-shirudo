import { useCallback, useEffect, useState } from "react";
import { useLang } from "./i18n.jsx";
import { apiFetch, post, short, setToken } from "./api.js";
import Stat from "./components/Stat.jsx";
import Pipeline from "./components/Pipeline.jsx";
import Now from "./components/Now.jsx";
import Upatches from "./components/Upatches.jsx";
import Packages from "./components/Packages.jsx";
import Replica from "./components/Replica.jsx";
import Help from "./components/Help.jsx";
import Passes from "./components/Passes.jsx";
import History from "./components/History.jsx";
import Advisories from "./components/Advisories.jsx";
import Targets from "./components/Targets.jsx";
import Notices from "./components/Notices.jsx";
import Events from "./components/Events.jsx";
import Log from "./components/Log.jsx";
import CaseDrawer from "./components/CaseDrawer.jsx";
import Settings from "./components/Settings.jsx";
import Tools from "./components/Tools.jsx";

export default function App() {
  const { lang, setLang } = useLang();
  const [session, setSession] = useState(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const zh = lang === "zh";

  function lock() {
    setToken("");
    setSession(null);
    setMessage("");
  }

  async function signIn(event) {
    event.preventDefault();
    const input = event.currentTarget.elements.admin;
    setToken(input.value);
    input.value = "";
    setBusy(true);
    try {
      const response = await apiFetch("/api/state");
      if (!response.ok) throw new Error();
      setSession(await response.json());
      setMessage("");
    } catch {
      setToken("");
      setMessage(zh ? "無法登入，請確認管理權杖和服務狀態。" : "Check the admin token and operator status.");
    } finally {
      setBusy(false);
    }
  }

  if (session) return <Dashboard initial={session} lock={lock} />;
  return <main className="login">
    <form onSubmit={signIn}>
      <div className="login-brand"><img src="/pyshirudo.svg" width="28" height="28" alt="" />
        <strong>pyshirudo</strong><small>v0.1.0 · Research Preview</small></div>
      <h1>{zh ? "登入本機管理介面" : "Sign in to the local operator"}</h1>
      <p>{zh ? "請在 Operator 資料目錄讀取 " : "In the operator data directory, open "}
        <code>admin_token</code>{zh ? "，貼上檔案內容。請勿使用 Target 的回報權杖。" :
        " and paste its contents. Keep the target report token separate."}</p>
      <label>{zh ? "管理權杖" : "Admin token"}
        <input name="admin" required type="password" autoComplete="off" disabled={busy} />
      </label>
      {message && <p role="alert">{message}</p>}
      <div className="login-actions"><button disabled={busy}>{zh ? "登入" : "Sign in"}</button>
        <button type="button" className="ghost" onClick={() => setLang(zh ? "en" : "zh")}>
          {zh ? "English" : "繁體中文"}</button></div>
    </form>
  </main>;
}

function Dashboard({ initial, lock }) {
  const [state, setState] = useState(initial);
  const [error, setError] = useState(null);
  const [open, setOpen] = useState(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [toolsOpen, setToolsOpen] = useState(false);
  const { t, span, lang, setLang } = useLang();

  const load = useCallback(() => {
    apiFetch("/api/state").then(async (r) => {
      if (r.status === 401) { lock(); return; }
      if (!r.ok) throw new Error();
      setState(await r.json());
      setError(null);
    })
      .catch(() => setError("offline"));
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 2000); return () => clearInterval(t); }, [load]);

  const act = async (id, action) => {
    if (action === "resume" && !window.confirm(t("confirm_resume", { id }))) return;
    if (action === "withdraw" && !window.confirm(t("confirm_withdraw", { id }))) return;
    setBusy(true);
    const answer = await post(`/api/upatches/${id}/${action}`).catch(() => ({ message: t("request_failed") }));
    setNotice(t(`did_${action}`, { id: short(id), m: answer.message }));
    setBusy(false); load();
  };
  const runScan = async () => { await post("/api/scan/run"); setNotice(t("scan_requested")); load(); };

  if (!state) return <main className="boot">{error ? t(error) : t("loading")}</main>;
  const { scan, tree, targets, advisories, counts, events, notices, operator, settings, now,
    packages, passes, history, usage_total: usageTotal } = state;
  const cc = settings.claude_code;
  const hits = tree.upatches.reduce((sum, u) => sum + u.hits, 0);
  const online = targets.filter((t) => t.online).length;

  return (
    <main>
      {/* The bar: who this is, and the places one goes from here. */}
      <header className="bar">
        <div className="brand">
          <img className="mark" src="/pyshirudo.svg" width="24" height="24" alt="" />
          <b>pyshirudo</b>
          <span className="brand-sub">operator</span>
        </div>
        <nav className="bar-nav" aria-label={t("menu")}>
          <button className="ghost" onClick={() => setToolsOpen(true)}>{t("tools")}</button>
          <button className="ghost" onClick={() => setSettingsOpen(true)}>{t("settings")}</button>
          <button className="ghost" onClick={() => setHelpOpen(true)}>{t("help")}</button>
          <button className="ghost" onClick={lock}>{lang === "zh" ? "登出" : "Sign out"}</button>
          <div className="lang" role="group" aria-label="Language">
            <button className={lang === "zh" ? "on" : ""} onClick={() => setLang("zh")}>中文</button>
            <button className={lang === "en" ? "on" : ""} onClick={() => setLang("en")}>EN</button>
          </div>
        </nav>
      </header>

      {/* The page's own head: what it is, how things stand, and the one action. */}
      <section className="hero">
        <div className="hero-text">
          <h1>{t("overview")}</h1>
          <p>{t("tagline")}</p>
        </div>
        <div className="hero-side">
          <ul className="status-line">
            {error && <li className="bad"><i />{t(error)}</li>}
            <li className={scan.running ? "live" : "idle"}>
              <i />
              {scan.running ? t("scanning", { t: span(now - scan.pass_started) })
                + (scan.calls_now != null && operator.budget ? ` · ${t("calls_now", { n: scan.calls_now, b: operator.budget })}` : "")
                : scan.next_at ? t("next_pass", { t: span(scan.next_at - now) }) : t("unscheduled")}
            </li>
            <li className={tree.signed ? "good" : "warn"}>
              <i />{t(tree.signed ? "tree_signed" : "tree_unsigned", { n: tree.generation })}
            </li>
            <li className={cc.enabled && cc.logged_in ? "good" : "warn"}>
              <i />
              <button className="inline" onClick={() => setSettingsOpen(true)}>
                {t(!cc.enabled ? "cc_badge_off" : cc.logged_in ? "cc_badge_on" : "cc_badge_out")}
              </button>
            </li>
            {scan.paused && <li className="warn"><i />{t("paused")}</li>}
          </ul>
          <button className="primary hero-action" disabled={scan.running} onClick={runScan}>
            {scan.running ? t("scan_running") : t("scan_now")}
          </button>
        </div>
      </section>
      {notice && <div className="notice" onClick={() => setNotice(null)}>{notice}</div>}

      <section className="stats">
        <Stat label={t("stat_hosts")} value={`${online}/${targets.length}`} tone={online ? "good" : "warn"} />
        <Stat label={t("stat_advisories")} value={advisories.length} />
        <Stat label={t("stat_enforcing")} value={tree.upatches.filter((u) => u.mode === "enforce").length} tone="good" />
        <Stat label={t("stat_observing")} value={tree.upatches.filter((u) => u.mode === "observe").length} />
        <Stat label={t("stat_hits")} value={hits} tone={hits ? "bad" : ""} hint={t("stat_hits_hint")} />
        <Stat label={t("stat_calls")} value={scan.usage ? scan.usage.calls : "—"}
          hint={t("stat_calls_hint", { n: operator.budget || t("unlimited"),
            j: operator.jobs || t("unlimited"), effort: operator.effort })} />
      </section>

      <Pipeline counts={counts} tree={tree} scan={scan} />
      <Now scan={scan} now={now} />

      <div className="grid">
        <div className="col">
          <section className="panel">
            <h2>{t("replica")}</h2>
            <Replica targets={targets} onOpen={setOpen} />
          </section>
          <section className="panel">
            <h2>{t("packages")}</h2>
            <Packages packages={packages} />
          </section>
          <section className="panel">
            <h2>{t("upatches")}</h2>
            <Upatches tree={tree} soakCalls={operator.soak_calls} soakBy={operator.soak_by} now={now} onOpen={setOpen} onAct={act} busy={busy} />
          </section>
          <section className="panel">
            <h2>{t("advisories")}</h2>
            <Advisories rows={advisories} onOpen={setOpen} />
          </section>
        </div>
        <div className="col side">
          <section className="panel"><h2>{t("targets")}</h2><Targets targets={targets} now={now} /></section>
          <section className="panel"><h2>{t("notices")}</h2><Notices notices={notices} sending={Boolean(settings.notify_host)} /></section>
          <section className="panel"><h2>{t("events")}</h2><Events events={events} /></section>
          <section className="panel"><h2>{t("passes")}</h2><Passes passes={passes} total={usageTotal} /></section>
          <section className="panel"><h2>{t("history")}</h2><History history={history} /></section>
          <section className="panel"><h2>{t("log")}</h2><Log lines={scan.log} /></section>
        </div>
      </div>
      <footer>
        {t("footer", {
          interval: span(operator.interval),
          soak: operator.soak == null ? t("soak_never") : t(`soak_${operator.soak_by}`, { t: span(operator.soak), n: operator.soak_calls }),
          model: settings.model, backend: settings.backend, data: operator.data,
        })}
        {operator.key ? ` · ${t("key", { k: operator.key })}` : ""} · pyshirudo {operator.version}
      </footer>
      {open && <CaseDrawer id={open} onClose={() => setOpen(null)} />}
      {helpOpen && <Help state={state} onClose={() => setHelpOpen(false)} />}
      {toolsOpen && <Tools audits={state.audits} onClose={() => setToolsOpen(false)} onChanged={load} />}
      {settingsOpen && <Settings current={settings} keys={operator.keys} signer={operator.key} onClose={() => setSettingsOpen(false)} onSaved={load} />}
    </main>
  );
}
