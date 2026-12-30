import { NightSky, AppearanceSettings } from "@appearance";
import { useConfirmation } from "@/components/shell/ConfirmAction";
import { Label } from "@/components/ui/label";
import { UserRound } from "lucide-react";
import Brand from "@/components/Brand";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { Card, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { useCallback, useEffect, useReducer, useRef, useState } from "react";
import { BRAND, useLang } from "./i18n.jsx";
import { apiFetch, post, short, loadSession, failureText } from "./api.js";
import Icon from "./components/Icon.jsx";
import Navigation, { readRoute, reviewReasons } from "./components/Navigation.jsx";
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
import Adapters, { AdapterSummary } from "./components/Adapters.jsx";
import SecurityReport from "./components/SecurityReport";
import { clearSummaries } from "./lib/security-report";
import { RedTeam } from "./components/RedTeam.jsx";
import Notices from "./components/Notices.jsx";
import Events from "./components/Events.jsx";
import Log from "./components/Log.jsx";
import CaseDrawer from "./components/CaseDrawer.jsx";
import Settings from "./components/Settings.jsx";
import Tools from "./components/Tools.jsx";

function Panel({ title, icon, id, more, children }) {
  const { t } = useLang();
  return (
    <Card className="panel" id={id}>
      <CardTitle><Icon name={icon} size={19} />{title}
        {more && <a className="more" href={`#/${more}`}>{t("show_all")} <Icon name="right" size={14} /></a>}
      </CardTitle>
      {children}
    </Card>
  );
}

export default function App() {
  const { t, lang, setLang } = useLang();
  const [session, setSession] = useState(null);
  const [restoring, setRestoring] = useState(true);
  const channel = useRef(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const zh = lang === "zh";

  useEffect(() => {
    if (!session) document.title = `${BRAND} · ${t("system_name")}`;
  }, [session, t]);

  const clearSession = useCallback((expired = false) => {
    clearSummaries();
    setSession(null);
    setShowPassword(false);
    setMessage(expired ? "session_expired" : "");
    window.history.replaceState(null, "", window.location.pathname);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    let disposed = false;
    async function restore() {
      try {
        const response = await apiFetch("/api/session", { signal: controller.signal });
        if (!response.ok) throw new Error("Session check failed");
        if ((await response.json()).authenticated) {
          const initial = await loadSession(controller.signal);
          if (!disposed) setSession(initial);
        }
      } catch {
        if (!disposed) setMessage("login_unavailable");
      } finally {
        clearTimeout(timer);
        if (!disposed) setRestoring(false);
      }
    }
    restore();
    if (typeof BroadcastChannel !== "undefined") {
      channel.current = new BroadcastChannel("depend-shirudo.auth");
      channel.current.onmessage = ({ data }) => {
        if (data === "logout") {
          disposed = true;
          controller.abort();
          clearSession();
          setRestoring(false);
        }
      };
    }
    return () => {
      disposed = true;
      clearTimeout(timer);
      controller.abort();
      channel.current?.close();
    };
  }, [clearSession]);

  const lock = useCallback(async (cause) => {
    if (cause === "expired") {
      clearSession(true);
      return;
    }
    const answer = await post("/api/logout");
    if (!answer.ok && answer.status !== 401) {
      setMessage("logout_failed");
      return;
    }
    channel.current?.postMessage("logout");
    clearSession();
  }, [clearSession]);

  async function signIn(event) {
    event.preventDefault();
    if (busy) return;
    const fields = event.currentTarget.elements;
    const credentials = { username: fields.username.value.trim(), password: fields.password.value };
    fields.password.value = "";
    setShowPassword(false);
    setMessage("");
    setBusy(true);
    try {
      const answer = await post("/api/login", credentials);
      if (!answer.ok) {
        setMessage(answer.status === 429 ? "login_limit" : answer.status === 401 ? "login_error"
          : answer.issue === "request_unconfirmed" ? "offline" : "login_unavailable");
        return;
      }
      const initial = await loadSession(AbortSignal.timeout(15000));
      if (!initial) throw new Error("Session unavailable");
      clearSummaries();
      setSession(initial);
    } catch {
      setMessage("login_unavailable");
    } finally {
      setBusy(false);
    }
  }

  if (restoring) return <main className="login restoring" role="status">
    <Brand /><span>{t("restoring")}</span>
  </main>;
  if (session) return <Dashboard initial={session} lock={lock} logoutError={message} />;
  return (
    <main className="login">
      <NightSky />
      <header className="bar">
        <Brand />
        <Button variant="ghost" type="button" className="language" onClick={() => setLang(zh ? "en" : "zh")}>
          <Icon name="globe" size={16} />{zh ? "English" : "繁體中文"}
        </Button>
      </header>
      <Card className="access"><form onSubmit={signIn}>
        <img src="/depend-shirudo.svg" width="50" height="57" alt="" />
        <h1>{t("system_name")}</h1>
        <p className="login-intro">{t("login_intro")}</p>
        <div className="login-fields">
          <div>
            <Label htmlFor="username">{t("username")}</Label>
            <div className="credential">
              <UserRound size={18} aria-hidden="true" />
              <Input id="username" name="username" required autoComplete="username"
                maxLength={64} spellCheck={false} autoCapitalize="none" disabled={busy}
                placeholder={t("username_hint")} aria-invalid={message === "login_error"}
                onChange={() => message && setMessage("")} />
            </div>
          </div>
          <div>
            <Label htmlFor="password">{t("password")}</Label>
            <div className="credential">
              <Icon name="lock" size={18} />
              <Input id="password" name="password" required type={showPassword ? "text" : "password"}
                maxLength={256} autoComplete="current-password" spellCheck={false} autoCapitalize="none"
                disabled={busy} placeholder={t("password_hint")} aria-invalid={message === "login_error"}
                onChange={() => message && setMessage("")} />
              <Button variant="ghost" size="icon-sm" type="button" className="ghost" disabled={busy}
                aria-label={t(showPassword ? "hide_password" : "show_password")}
                onClick={() => setShowPassword(!showPassword)}>
                <Icon name={showPassword ? "hidden" : "eye"} size={18} />
              </Button>
            </div>
          </div>
        </div>
        {message && <Alert variant="destructive" className="login-error"><AlertDescription>{t(message)}</AlertDescription></Alert>}
        <Button className="primary sign-in" type="submit" disabled={busy}>
          {t(busy ? "signing_in" : "sign_in")}
        </Button>
        <p className="access-note"><Icon name="shield" size={15} />{t("login_note")}</p>
      </form></Card>
      <footer>
        <span><Icon name="terminal" size={16} />{window.location.host}</span>
        <span>v0.1.0 <i /> Research Preview</span>
      </footer>
    </main>
  );
}

function Dashboard({ initial, lock, logoutError }) {
  const [state, setState] = useState(initial);
  const [error, setError] = useState(null);
  const [open, setOpen] = useState(null);
  const { ask, confirmation } = useConfirmation();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState(null);
  const [helpOpen, setHelpOpen] = useState(false);
  const { t, span } = useLang();
  const [{ page, review }, setRoute] = useState(readRoute);
  const [instance, setInstance] = useState("");
  const [advisoryFilter, setAdvisoryFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [allPackages, setAllPackages] = useState(false);
  const [onlyAffected, setOnlyAffected] = useState(true);
  const [expanded, setExpanded] = useState(new Set());
  const heading = useRef(null);

  useEffect(() => {
    document.title = page === "overview" ? `${BRAND} · ${t("system_name")}` : `${t(`nav_${page}`)} · ${BRAND}`;
  }, [page, t]);

  useEffect(() => { heading.current?.focus({ preventScroll: true }); }, [page]);

  useEffect(() => {
    const navigate = () => {
      setRoute(readRoute());
      setOpen(null);
      setHelpOpen(false);
      setNotice(null);
      window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", navigate);
    return () => {
      window.removeEventListener("hashchange", navigate);
    };
  }, []);

  const replicaQuery = page === "dependencies" ? `?replica=${encodeURIComponent(instance)}` : "";
  const [revision, load] = useReducer((n) => n + 1, 0);

  // Schedule after completion. A new selection, manual refresh or logout
  // disposes of the previous request before it can replace a newer snapshot.
  useEffect(() => {
    let timer;
    let request;
    let disposed = false;
    const poll = async () => {
      if (document.hidden || disposed || request) return;
      request = new AbortController();
      const timeout = setTimeout(() => request.abort(), 15000);
      let delay = 5000;
      try {
        const r = await apiFetch(`/api/state${replicaQuery}`, { signal: request.signal });
        if (disposed) return;
        if (r.status === 401) { lock("expired"); return; }
        if (!r.ok) throw new Error();
        const next = await r.json();
        if (disposed) return;
        setState(next);
        setError(null);
        if (next.scan.running || next.scan.pending || next.adapters?.lab?.running) delay = 2000;
      } catch {
        if (!disposed) setError("offline");
      } finally {
        clearTimeout(timeout);
        request = null;
        if (!disposed && !document.hidden) timer = setTimeout(poll, delay);
      }
    };
    const onVisibility = () => { clearTimeout(timer); if (!document.hidden) poll(); };
    document.addEventListener("visibilitychange", onVisibility);
    if (revision || replicaQuery) poll();
    else timer = setTimeout(poll, 2000);
    return () => {
      disposed = true;
      clearTimeout(timer);
      request?.abort();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [replicaQuery, revision, lock]);

  const act = async (id, action) => {
    if (action === "resume" && !(await ask(t("resume"), t("confirm_resume", { id })))) return;
    if (action === "withdraw" && !(await ask(t("withdraw"), t("confirm_withdraw", { id })))) return;
    setBusy(true);
    try {
      const answer = await post(`/api/upatches/${id}/${action}`, { generation: state.tree.generation });
      setNotice(answer.ok ? t(`did_${action}`, { id: short(id), m: answer.message })
        : failureText(t, answer));
    } catch {
      setNotice(t("request_failed"));
    } finally { setBusy(false); load(); }
  };
  const runScan = async () => {
    setBusy(true);
    try {
      const answer = await post("/api/scan/run");
      setNotice(answer.ok ? t("scan_requested") : failureText(t, answer));
    } catch {
      setNotice(t("request_failed"));
    } finally { setBusy(false); load(); }
  };

  const { scan, tree, targets, deployment, advisories, counts, events, notices = [], operator, settings, now,
    packages, passes, history, usage_total: usageTotal } = state;
  const admin = state.viewer?.role === "admin";
  const cc = settings.claude_code;
  const scanState = !scan.enabled ? "scan_disabled" : scan.running ? "scan_running" : scan.pending ? "scan_pending" : null;
  const published = (mode) => tree.upatches.filter((u) => u.mode === mode).length;
  const groups = reviewReasons.map((reason) => ({
    reason, count: tree.upatches.filter((u) => u.review.includes(reason)).length,
  })).filter((g) => g.count);
  const online = targets.filter((t) => t.online).length;
  const inventories = new Set(targets.filter((t) => t.inventory_only).map((t) => t.service)).size;

  const overview = page === "overview";
  const dependencies = page === "dependencies" || page === "packages";
  const selectInstance = (id) => {
    setInstance(id);
    setExpanded(new Set());
  };

  return (
    <Navigation admin={admin} page={page} scan={scan} tree={tree} advisories={advisories} error={error}
      onHelp={() => setHelpOpen(true)} lock={lock} load={load} now={now}>
      <section className="hero">
        <div className="hero-text">
          <h1 ref={heading} tabIndex={-1}>{overview ? t("overview") : t(`nav_${dependencies ? "dependencies" : page}`)}</h1>
          {overview ? (
            <ul className="status-line">
              {error && <li className="bad"><i />{t(error)}</li>}
              <li className={scan.running ? "live" : "idle"}>
                <i />
                <a href="#/scans">{scan.running ? t("scanning", { t: span(now - scan.pass_started) })
                  + (scan.calls_now != null && operator.budget ? ` · ${t("calls_now", { n: scan.calls_now, b: operator.budget })}` : "")
                  : scan.next_at ? t("next_pass", { t: span(scan.next_at - now) }) : t("unscheduled")}</a>
              </li>
              <li className={tree.signed ? "good" : "warn"}>
                <i />{t(tree.signed ? "tree_signed" : "tree_unsigned", { n: tree.generation })}
              </li>
              {admin && <li className={cc.enabled && cc.logged_in ? "good" : "warn"}>
                <i />
                <a className="inline" href="#/settings">
                  {t(!cc.enabled ? "cc_badge_off" : cc.logged_in ? "cc_badge_on" : "cc_badge_out")}
                </a>
              </li>}
              {scan.paused && <li className="warn"><i />{t("paused")}</li>}
            </ul>
          ) : error ? <div className="offline">{t(error)}</div>
            :
            page === "adapters" && state.adapters ? <AdapterSummary adapters={state.adapters} />
            : page === "settings" && admin ? <p className="page-description">{t("set_intro")}</p>
            : page === "tools" ? <p className="page-description">{t("tools_intro")}</p>
            : null}
        </div>
        {admin && (overview || page === "scans") && (
          <Button className="primary hero-action" disabled={!!scanState || busy || !!error} onClick={runScan}>
            <Icon name="scan" size={19} />{t(scanState || "scan_now")}
          </Button>
        )}
      </section>
      {logoutError && <Alert variant="destructive" className="notice" role="alert">
        <AlertDescription>{t(logoutError)}</AlertDescription>
      </Alert>}
      {notice && <Alert className="notice" role="status">
        {notice}
        <Button variant="ghost" size="sm" className="quiet" onClick={() => setNotice(null)} aria-label={t("close")}><Icon name="close" /></Button>
      </Alert>}

      {overview && <>
        <Card className="stats">
          <Stat href="#/services" icon="server" label={t("stat_hosts")} value={online} total={targets.length}
            tone={online < targets.length ? "warn" : ""} />
          <Stat href="#/advisories" icon="alert" label={t("stat_advisories")} value={advisories.length} tone="warn"
            hint={inventories ? t("inv_coverage") : undefined} />
          <Stat href="#/upatches" icon="shield" label={t("stat_enforcing")} value={deployment.enforcing}
            total={published("enforce")} hint={t("deployment_hint")} tone="good" />
          <Stat href="#/upatches" icon="eye" label={t("stat_observing")} value={deployment.observing}
            total={published("observe")} hint={t("deployment_hint")} tone="violet" />
          <Stat href="#/activity" icon="blocked" label={t("stat_hits")} value={deployment.blocked ?? "—"} tone="bad"
            hint={t(deployment.blocked == null ? "hits_unknown" : "stat_hits_hint")} />
          <Stat href="#/scans" icon="cpu" label={t("stat_calls")} value={scan.usage ? scan.usage.calls : "—"}
            hint={t("stat_calls_hint", { n: operator.budget || t("unlimited"),
              j: operator.jobs || t("unlimited"), effort: operator.effort })} />
        </Card>

        {groups.length > 0 && <section className="review-bar" aria-label={t("review")}>
          <strong><Icon name="alert" size={16} />{t("review")}</strong>
          {groups.map(({ reason, count }) => (
            <a className="chip" key={reason} href={`#/upatches/${reason}`}>
              {t(`review_${reason}`)} <b>{count}</b><Icon name="right" size={13} />
            </a>
          ))}
        </section>}

        <Pipeline counts={counts} tree={tree} scan={scan} />
        <div className="grid overview-lists">
          <Panel icon="activity" title={t("recent_events")} more="activity">
            <Events events={events.slice(0, 5)} />
          </Panel>
          <Panel icon="server" title={t("service_health")} more="services">
            <Targets targets={targets} now={now} compact />
          </Panel>
        </div>
        {admin && <footer>
          {t("footer", {
            interval: span(operator.interval),
            soak: operator.soak == null ? t("soak_never") : t(`soak_${operator.soak_by ?? "time"}`, { t: span(operator.soak), n: operator.soak_calls }),
            model: settings.model, backend: settings.backend, data: operator.data,
          })}
          {operator.key ? ` · ${t("key", { k: operator.key })}` : ""} · {BRAND} {operator.version}
        </footer>}
      </>}

      {page === "scans" && <>
        <Now scan={scan} now={now} />
        <Panel icon="history" title={t("passes")}><Passes passes={passes} total={usageTotal} /></Panel>
        {admin && <Panel icon="terminal" title={t("activity_log")}><Log lines={scan.log} /></Panel>}
      </>}

      {page === "services" && <Panel icon="server" title={t("targets")}>
        {inventories > 0 && <p className="muted">{t("inv_intro", { n: inventories })}</p>}
        <Targets targets={targets} now={now} onSelect={selectInstance} />
      </Panel>}

      {page === "adapters" && <Adapters adapters={state.adapters} offline={!!error} load={load} />}
      {page === "redteam" && <RedTeam />}
      {page === "reports" && <SecurityReport state={state} stale={!!error} />}

      {dependencies && <>
        <Tabs value={page} activationMode="manual" onValueChange={next => { window.location.hash = "/" + next; }}>
          <TabsList className="section-tabs" aria-label={t("nav_dependencies")}>
            <TabsTrigger value="dependencies" asChild><a href="#/dependencies">{t("replica")}</a></TabsTrigger>
            <TabsTrigger value="packages" asChild><a href="#/packages">{t("nav_packages")}</a></TabsTrigger>
          </TabsList>
          <TabsContent value={page}>
        <Card className="panel inventory">
          {page === "packages"
            ? <Packages packages={packages} all={allPackages} setAll={setAllPackages} />
            : <Replica targets={targets} onOpen={admin ? setOpen : null} data={state.replica}
                instance={instance} setInstance={selectInstance} open={expanded} setOpen={setExpanded}
                onlyAffected={onlyAffected} setOnlyAffected={setOnlyAffected} />}
        </Card>
          </TabsContent>
        </Tabs>
      </>}

      {page === "advisories" && <Card className="panel inventory">
        {inventories > 0 && <p className="muted">{t("inv_coverage")}</p>}
        <Advisories rows={advisories} onOpen={admin ? setOpen : null} filter={advisoryFilter}
          setFilter={setAdvisoryFilter} query={query} setQuery={setQuery} />
      </Card>}

      {page === "upatches" && <Card className="panel inventory" id="upatches">
        <Upatches tree={tree} soakCalls={operator.soak_calls} soakBy={operator.soak_by ?? "time"} now={now} onOpen={admin ? setOpen : null} onAct={admin ? act : null} busy={busy || !!error}
          review={review} groups={groups} />
      </Card>}

      {page === "activity" && <>
        {admin && state.notices && <Panel icon="bell" title={t("notices")}>
          <Notices notices={notices} sending={Boolean(settings.notify_host)} />
        </Panel>}
        <div className="grid activity-lists">
          <Panel icon="activity" title={t("events")}><Events events={events} /></Panel>
          <Panel icon="history" title={t("tree_history")}><History history={history} /></Panel>
        </div>
      </>}

      {confirmation}
      {admin && open && <CaseDrawer id={open} onClose={() => setOpen(null)} />}
      {!admin && (page === "tools" || (page === "settings" && !AppearanceSettings)) && (
        <Alert><Icon name="lock" /><AlertDescription>{t("admin_only")}</AlertDescription></Alert>
      )}
      {admin && page === "tools" && <Tools audits={state.audits} onChanged={load} />}
      {page === "settings" && AppearanceSettings && <AppearanceSettings />}
      {admin && page === "settings" && <Settings current={settings} keys={operator.keys} signer={operator.key} onSaved={load} />}
      {helpOpen && <Help state={state} onClose={() => setHelpOpen(false)} />}
    </Navigation>
  );
}
