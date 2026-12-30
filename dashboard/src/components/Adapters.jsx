import { Card, CardTitle } from "@/components/ui/card";
import { Accordion, AccordionItem, AccordionTrigger, AccordionContent } from "@/components/ui/accordion";
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Button } from "@/components/ui/button";
import { useState } from "react";
import { failureText, post } from "../api.js";
import { useLang } from "../i18n.jsx";
import Icon from "./Icon.jsx";
import Badge from "./Badge.jsx";
import "./Adapters.css";

const runtimeNames = {
  cpython: "CPython", node: "Node.js", jvm: "JVM", dotnet: ".NET", ruby: "Ruby",
  php: "PHP", beam: "BEAM", go: "Go", cpp: "C++", rust: "Rust",
};
const runtimeName = (key) => runtimeNames[key] ?? key;
const languagesOf = (services) => [...new Set(services.map((s) => s.language))].sort();
const knownErrors = ["timeout", "incomplete", "runner_failed", "lab_busy", "lab_disabled"];
const statusFilters = {
  adapter_reporting: (s) => s.online > 0,
  adapter_wait: (s) => !s.instances,
  host_offline: (s) => s.instances > 0 && !s.online,
  adapter_active: (s) => s.installed > 0,
  adapter_live: (s) => s.live_verified,
  adapter_held: (s) => s.held,
  adapter_queued: (s) => s.pending,
  mode_observe: (s) => s.mode === "observe",
  mode_enforce: (s) => s.mode === "enforce",
  adapter_mixed: (s) => s.mode === "mixed",
};

export function AdapterSummary({ adapters }) {
  const { t } = useLang();
  const { services = [] } = adapters;
  const online = services.filter(statusFilters.adapter_reporting).length;
  return (
    <ul className="status-line adapter-line">
      <li><Icon name="network" size={15} />OpenTelemetry Demo</li>
      <li>{t("adapter_mapped", { n: services.length })}</li>
      <li>{t("adapter_languages", { n: languagesOf(services).length })}</li>
      <li className={online ? "good" : ""}><i /><a href="#/services">{t("adapter_online", { n: online })}</a></li>
    </ul>
  );
}

function HealthMethods({ services, offline, calls, duration }) {
  const { t } = useLang();
  const enrolled = services.filter(s => s.health_method);
  if (!enrolled.length) return null;
  const reports = enrolled.map(s => s.health_method);
  const current = reports.filter(r => !offline && r.confirmed);
  const observing = current.filter(r => r.mode === "observe");
  const stages = new Set(current.map(r => r.mode));
  const stage = offline ? "offline" : current.length < enrolled.length ? "incomplete"
    : stages.size > 1 ? "mixed" : current[0].mode;
  const minimum = observing.length ? Math.min(...observing.map(r => r.calls)) : 0;
  const tone = { observe: "wait", enforce: "good", off: "shield" }[stage] || "warn";

  return <Card className="panel adapter-health">
    <div className="adapter-heading">
      <CardTitle><Icon name="activity" size={19} />{t("health_title")}</CardTitle>
      <Badge tone={tone}>{t("health_" + stage)}</Badge>
    </div>
    <p className="adapter-hint">{t("health_scope")}</p>
    <Accordion type="single" collapsible>
      <AccordionItem value="receipts">
        <AccordionTrigger>
          <span className="health-summary">
            <strong>{t("health_confirmed", { n: current.length, total: enrolled.length })}</strong>
            {observing.length > 0 && <span>{t("health_progress", { n: minimum, calls, duration })}</span>}
            <span className="health-details">{t("health_receipts")}</span>
          </span>
        </AccordionTrigger>
        <AccordionContent>
          <ul className="health-methods">
            {enrolled.map(({ service, health_method: row }) => (
              <li key={service}>
                <div className="health-name"><b>{service}</b>
                  {row.generation != null && <span>{t("adapter_generation", { n: row.generation })}</span>}
                </div>
                {!offline && row.confirmed ? <div className="health-detail">
                  <span>{t(row.active === 1 ? "health_working" : "health_total")}</span>
                  <span>{t("health_calls", { n: row.calls })}</span>
                </div> : <span className="warn">{t(offline ? "health_offline" : row.held ? "adapter_held" : "adapter_unconfirmed")}</span>}
              </li>
            ))}
          </ul>
        </AccordionContent>
      </AccordionItem>
    </Accordion>
  </Card>;
}

function RuntimeLab({ runtimes, lab, offline, load, runtime, onFilter }) {
  const { t, lang } = useLang();
  const [sending, setSending] = useState(false);
  const [failure, setFailure] = useState("");
  const passed = runtimes.filter((item) => item.verified).length;
  const methods = runtimes.filter((item) => item.verified && item.method_checks > 0).length;
  const busy = sending || lab.running;
  const error = failure || lab.error;
  const when = (ts) => new Date(ts * 1000).toLocaleString(lang === "zh" ? "zh-TW" : "en-GB", {
    year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false,
  });

  const rehearse = async () => {
    if (busy || offline || !lab.enabled) return;
    setSending(true);
    setFailure("");
    try {
      const result = await post("/api/adapters/rehearse", {});
      if (!result.ok) setFailure(knownErrors.includes(result.message) ? result.message : failureText(t, result));
    } catch {
      setFailure("request_failed");
    } finally {
      setSending(false);
      load();
    }
  };

  return (
    <Card className="panel adapter-lab">
      <div className="adapter-heading">
        <div>
          <CardTitle><Icon name="cpu" size={19} />{t("adapter_lab")}</CardTitle>
          <div className="adapter-summary" role="status">
            <strong>{t("adapter_pass_count", { n: passed, total: runtimes.length })}</strong>
            {methods > 0 && <span>{t("adapter_method_count", { n: methods })}</span>}
            {busy ? <span><i className="pulse" />{t("adapter_running")}</span>
              : lab.finished && <span>{t("adapter_finished", { time: when(lab.finished) })}</span>}
          </div>
        </div>
        {lab.enabled && <Button className="primary" disabled={busy || offline} onClick={rehearse}>
          <Icon name="pipeline" size={17} />{t(busy ? "adapter_running" : "adapter_run")}
        </Button>}
      </div>
      <p className="adapter-hint">{t("adapter_lab_hint")}</p>
      {!busy && error && <p role="alert">
        {t("adapter_lab_error")} · {knownErrors.includes(error) ? t(`adapter_${error}`) : failure && failure !== "request_failed" ? failure : t("request_failed")}
      </p>}
      <div className="adapter-grid" role="group" aria-label={t("adapter_filter_runtime")}>
        {runtimes.map((item) => {
          const tested = item.checked_at != null;
          const status = item.verified ? "pass" : tested ? "fail" : "pending";
          const label = runtimeName(item.runtime);
          const hint = [t("adapter_filter_runtime"), tested && t("adapter_finished", { time: when(item.checked_at) }),
            item.method_checks > 0 && t("adapter_method_checks", { n: item.method_checks }),
            tested && t("adapter_checks", { n: item.checks })].filter(Boolean).join(" · ");
          return (
            <Button variant="outline" key={item.runtime} aria-pressed={runtime === item.runtime}
              title={hint}
              onClick={() => onFilter(runtime === item.runtime ? "" : item.runtime)}>
              <span className="adapter-name"><i className={`dot ${status}`} />{label}</span>
              <span className="adapter-result">
                {item.verified && item.checks ? t("adapter_checks_passed", { n: item.checks }) : t(`adapter_${status}`)}
              </span>
            </Button>
          );
        })}
      </div>
    </Card>
  );
}

function ServiceRow({ row }) {
  const { t, lang } = useLang();
  const mode = { off: "adapter_off", observe: "mode_observe", enforce: "mode_enforce", mixed: "adapter_mixed" }[row.mode];
  const phase = [`P${row.stage}`, lang === "zh" && row.label, row.role === "tool" && t("adapter_tool")].filter(Boolean);
  const desired = row.desired_generation;
  const runtime = runtimeName(row.runtime);
  return (
    <TableRow>
      <TableCell><b>{row.service}</b><div className="sub">{phase.join(" · ")}</div></TableCell>
      <TableCell data-label={t("adapter_language")}>
        {row.language}{runtime !== row.language && <span className="sub adapter-runtime">{runtime}</span>}
      </TableCell>
      <TableCell data-label={t("adapter_replicas")}>
        {row.instances > 0 ? (
          <span className="adapter-name"><i className={row.online ? "dot on" : "dot"} />
            {row.online} / {row.instances}{!row.online && <> · {t("host_offline")}</>}
          </span>
        ) : <span className="muted">{t("adapter_wait")}</span>}
        {row.inventory_only && row.online > 0 && <div className="sub">{t("inv_count", { n: row.package_count })}</div>}
      </TableCell>
      <TableCell data-label={t("adapter_switch")}>
        {row.held ? <Badge tone="warn">{t("adapter_held")}</Badge>
          : row.live_verified ? <Badge tone="good">{t("adapter_confirmed")}</Badge>
          : <span className="muted">{t(row.inventory_only ? "inv_only" : "adapter_unconfirmed")}</span>}
        {row.pending && !row.held && <div className="sub">{t("adapter_queued")}</div>}
        {row.live_verified && row.method_variant != null && <div className="sub">
          {row.method_variant === 0 ? t("adapter_original") : t("adapter_method_version", { n: row.method_variant })}
          {row.method_candidate != null && <> · {t("mode_observe")} #{row.method_candidate}</>}
        </div>}
        {desired != null && desired !== row.generation && <div className="sub">{t("adapter_target", { n: desired })}</div>}
      </TableCell>
      <TableCell data-label={t("adapter_mode")}>
        {row.online ? <>
          <Badge tone={{ observe: "wait", enforce: "good", mixed: "warn" }[row.mode]}>{mode ? t(mode) : "—"}</Badge>
          {row.generation != null && <span className="sub">{t("adapter_generation", { n: row.generation })}</span>}
          {row.installed > 0 && <div className="sub">{t("adapter_applied", { n: row.installed })}</div>}
          {row.mode === "observe" && row.calls != null && <div className="sub">{t("adapter_observed", { n: row.calls })}</div>}
        </> : <span className="muted">—</span>}
      </TableCell>
    </TableRow>
  );
}

export default function Adapters({ adapters, offline, load }) {
  const { t, span } = useLang();
  const [query, setQuery] = useState("");
  const [language, setLanguage] = useState("");
  const [runtime, setRuntime] = useState("");
  const [status, setStatus] = useState("");
  if (!adapters) return <Card className="panel"><p className="empty">{t("adapter_missing")}</p></Card>;

  const { services = [], runtimes = [], lab = {}, minimum_calls: calls, minimum_seconds: seconds } = adapters;
  const verified = services.filter(statusFilters.adapter_live).length;
  const needle = query.trim().toLowerCase();
  const visible = services.filter((s) =>
    (!language || language === s.language) && (!runtime || runtime === s.runtime)
    && (!status || statusFilters[status](s))
    && (!needle || [s.service, s.label, s.language, s.runtime, runtimeName(s.runtime)].join(" ").toLowerCase().includes(needle)));
  const reset = () => { setQuery(""); setLanguage(""); setRuntime(""); setStatus(""); };
  const duration = seconds % 60 ? span(seconds) : t("adapter_minutes", { n: seconds / 60 });

  return (
    <>
      <HealthMethods services={services} offline={offline} calls={calls} duration={duration} />
      <RuntimeLab runtimes={runtimes} lab={lab} offline={offline} load={load} runtime={runtime} onFilter={setRuntime} />
      <Card className="panel inventory adapter-services">
        <div className="adapter-heading">
          <CardTitle><Icon name="server" size={19} />{t(services.some(s => s.health_method) ? "health_business" : "adapter_service_list")}</CardTitle>
          <span className="muted">{t("adapter_live_total", { n: verified, total: services.length })}</span>
        </div>
        <p className="adapter-hint">{t("adapter_scope")}</p>
        <div className="filters">
          <Input type="search" aria-label={t("adapter_search")} placeholder={t("adapter_search")}
            value={query} onChange={(e) => setQuery(e.target.value)} />
          <NativeSelect value={language} onChange={(e) => setLanguage(e.target.value)} aria-label={t("adapter_all_languages")}>
            <NativeSelectOption value="">{t("adapter_all_languages")}</NativeSelectOption>
            {languagesOf(services).map((name) => <NativeSelectOption key={name}>{name}</NativeSelectOption>)}
          </NativeSelect>
          <NativeSelect value={status} onChange={(e) => setStatus(e.target.value)} aria-label={t("adapter_all_status")}>
            <NativeSelectOption value="">{t("adapter_all_status")}</NativeSelectOption>
            {Object.keys(statusFilters).map((key) => <NativeSelectOption key={key} value={key}>{t(key)}</NativeSelectOption>)}
          </NativeSelect>
        </div>
        {(query || language || runtime || status) && <div className="adapter-filter-info">
          {runtime && <Button variant="outline" size="sm" className="chip on" onClick={() => setRuntime("")}>
            {runtimeName(runtime)}<Icon name="close" size={14} />
          </Button>}
          <span role="status">{t("adapter_results", { n: visible.length, total: services.length })}</span>
          <Button variant="link" className="inline" onClick={reset}>{t("adapter_reset")}</Button>
        </div>}
        {visible.length ? <div className="scroll table-wrap">
          <Table className="table records" aria-label={t("adapter_service_list")}>
            <TableHeader><TableRow>
              {["service", "language", "replicas", "switch", "mode"].map((key) => (
                <TableHead scope="col" key={key}>{t(`adapter_${key}`)}</TableHead>
              ))}
            </TableRow></TableHeader>
            <TableBody>{visible.map((row) => <ServiceRow key={row.service} row={row} />)}</TableBody>
          </Table>
        </div> : <p className="empty" role="status">{t("adapter_empty")}</p>}
        {calls != null && seconds != null && <p className="adapter-policy">
          <Icon name="info" size={16} />{t("adapter_policy", { calls, duration })}
        </p>}
      </Card>
    </>
  );
}
