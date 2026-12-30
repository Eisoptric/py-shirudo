import { useState } from "react";
import {
  Activity,
  ArrowUpRight,
  Boxes,
  Info,
  ClipboardList,
  Download,
  FileText,
  Flag,
  FlaskConical,
  Printer,
  Radio,
  Server,
  ShieldCheck,
} from "lucide-react";
import { BRAND, useLang } from "../i18n";
import { readSummaries, securityReport } from "../lib/security-report";
import { Card, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import Badge from "./Badge";
import "./SecurityReport.css";

const labels = {
  zh: {
    inventoryOnly: "僅回報套件",
    inventoryHint: "這些容器提供套件清單。回報在線不代表已完成公告比對或載入修補。",
    asOf: "資料時間",
    snapshot: "目前快照",
    stale: "上次成功回報",
    download: "下載 JSON",
    print: "列印 / PDF",
    services: "回報服務",
    replicas: "在線副本",
    versions: "套件版本",
    matches: "相符公告",
    availability: "服務連線",
    recent: "最後回報",
    noData: "尚無服務回報",
    offline: "離線",
    partial: "部分在線",
    online: "在線",
    release: "修補部署",
    published: "已發佈",
    observe: "觀察中",
    enforce: "強制執行中",
    review: "待確認",
    blocked: "已記錄攔截",
    signed: "已簽章",
    unsigned: "未簽章",
    unpublished: "尚未發佈",
    generation: "第 {n} 代",
    checks: "跨語言驗收",
    confirmed: "線上確認載入",
    isolated: "隔離演練通過",
    pending: "尚未執行",
    running: "演練中",
    note: "相符公告按套件版本計算，無法單憑公告數判定實際風險。隔離演練不計入線上防護成效。",
    red: "紅隊演練報告",
    sim: "離線模擬",
    none: "此分頁尚無演練報告",
    hint: "保留此分頁最近 10 筆摘要，登出後清除。所有情境皆為內建模擬，對外驗證請求為 0。",
    missing: "服務失去回應",
    normal: "服務持續回應",
    halted: "自動停止",
    aborted: "手動停止",
    done: "演練完成",
    open: "查看演練",
    empty: "尚無資料",
    frames: "筆紀錄",
    summary: "即時摘要",
    adapters: "查看轉接器",
    patches: "查看修補",
    view: "查看服務",
  },
  en: {
    inventoryOnly: "Inventory only",
    inventoryHint:
      "These containers report package inventories. A current report does not establish advisory coverage or patch installation.",
    asOf: "Data as of",
    snapshot: "Live snapshot",
    stale: "Last known snapshot",
    download: "Download JSON",
    print: "Print / PDF",
    services: "Reporting services",
    replicas: "Online replicas",
    versions: "Package versions",
    matches: "Advisory matches",
    availability: "Service connectivity",
    recent: "Last report",
    noData: "No services have reported",
    offline: "Offline",
    partial: "Partially online",
    online: "Online",
    release: "Patch deployment",
    published: "Published",
    observe: "Observing",
    enforce: "Enforcing",
    review: "Needs review",
    blocked: "Recorded refusals",
    signed: "Signed",
    unsigned: "Unsigned",
    unpublished: "No publication",
    generation: "Generation {n}",
    checks: "Runtime verification",
    confirmed: "Confirmed live",
    isolated: "Isolated checks passed",
    pending: "Not run",
    running: "In progress",
    note: "Matching package versions alone cannot establish risk. Isolated checks do not measure live protection.",
    red: "Red team reports",
    sim: "Offline simulation",
    none: "No simulation reports in this tab",
    hint: "This tab keeps the 10 latest summaries until sign-out. All scenarios are simulated with zero requests to target hosts.",
    missing: "Service stops responding",
    normal: "Service remains responsive",
    halted: "Stopped automatically",
    aborted: "Stopped manually",
    done: "Completed",
    open: "View simulation",
    empty: "No data",
    frames: "records",
    summary: "Live summary",
    adapters: "View adapters",
    patches: "View patches",
    view: "View services",
  },
};

function download(report) {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(report, null, 2) + "\n"], { type: "application/json" }),
  );
  const link = document.createElement("a");
  link.href = url;
  link.download = "dependa-shirudo-security-" + (report.asOf || "snapshot").replace(/[:.]/g, "-") + ".json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function Heading({ icon: Icon, title, href, action, children }) {
  return (
    <CardTitle>
      <Icon size={18} />
      {title}
      {children}
      {href && (
        <a className="more" href={href}>
          {action}
          <ArrowUpRight size={14} />
        </a>
      )}
    </CardTitle>
  );
}

function Facts({ rows }) {
  return (
    <dl className="srpt-facts">
      {rows.map(([label, value]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>{value ?? "—"}</dd>
        </div>
      ))}
    </dl>
  );
}

function ServiceRows({ rows, m, stamp }) {
  return rows.map((row) => {
    const [tone, label] =
      row.online === row.total ? ["good", m.online] : row.online ? ["wait", m.partial] : ["idle", m.offline];
    return (
      <div className="srpt-line" key={JSON.stringify([row.name, row.version])}>
        <div>
          <strong>{row.name}</strong>
          {row.version && <span className="srpt-version">{row.version}</span>}
          <small>
            {m.recent} · {stamp(row.lastReport)}
          </small>
        </div>
        <span className="srpt-result">
          {row.online} / {row.total} <Badge tone={tone}>{label}</Badge>
        </span>
      </div>
    );
  });
}

export default function SecurityReport({ state, stale }) {
  const { lang, t } = useLang();
  const m = labels[lang];
  const [simulations] = useState(readSummaries);
  const report = securityReport(state, simulations, stale);
  const { services, replicas, patches, liveAdapters, isolatedChecks, offlineSimulations } = report;
  const date = new Intl.DateTimeFormat(lang === "zh" ? "zh-TW" : "en-GB", {
    dateStyle: "medium",
    timeStyle: "medium",
    hour12: false,
  });
  const stamp = (value) => (value ? date.format(new Date(value)) : "—");
  const connected = services.filter((row) => !row.inventoryOnly);
  const inventory = services.filter((row) => row.inventoryOnly);
  const indicators = [
    [Server, m.services, services.length, "services"],
    [Radio, m.replicas, replicas.online + " / " + replicas.total, "services"],
    [Boxes, m.versions, report.packageVersions, "packages"],
    [ClipboardList, m.matches, report.advisoryMatches, "advisories"],
  ];
  const status = patches.signed === null ? m.unpublished : patches.signed ? m.signed : m.unsigned;
  return (
    <div className="srpt">
      <div className="srpt-bar">
        <span className="srpt-print-brand">{BRAND}</span>
        <div className="srpt-stamp">
          <Badge tone={stale ? "warn" : "idle"}>{stale ? m.stale : m.snapshot}</Badge>
          <time dateTime={report.asOf || undefined}>
            {m.asOf} · {stamp(report.asOf)}
          </time>
        </div>
        <div className="srpt-actions">
          <Button variant="outline" onClick={() => window.print()}>
            <Printer />
            {m.print}
          </Button>
          <Button onClick={() => download(report)}>
            <Download />
            {m.download}
          </Button>
        </div>
      </div>
      <Card className="srpt-kpis" aria-label={m.summary}>
        {indicators.map(([Symbol, key, value, route]) => (
          <a key={key} href={"#/" + route}>
            <span>
              <Symbol size={16} />
              {key}
            </span>
            <strong>{value}</strong>
          </a>
        ))}
      </Card>
      <div className="srpt-columns">
        <div className="srpt-column">
          <Card className="panel">
            <Heading icon={Activity} title={m.availability} href="#/services" action={m.view} />
            {connected.length === 0 && <p className="empty">{m.noData}</p>}
            <ServiceRows rows={connected} m={m} stamp={stamp} />
          </Card>
          <Card className="panel">
            <Heading icon={Flag} title={m.red} href="#/redteam" action={m.open} />
            <div className="srpt-sim">
              <Badge tone="idle">{m.sim}</Badge>
              <span>{m.hint}</span>
            </div>
            {!offlineSimulations.length && (
              <div className="srpt-blank">
                <FileText size={20} />
                {m.none}
              </div>
            )}
            {offlineSimulations.map((row) => (
              <div key={row.started} className="srpt-line">
                <div>
                  <strong>{m[row.scenario]}</strong>
                  <small>
                    {stamp(row.ended)} · {row.frames} {m.frames}
                  </small>
                </div>
                <Badge tone={row.result === "halted" ? "wait" : row.result === "done" ? "good" : "idle"}>
                  {m[row.result]}
                </Badge>
              </div>
            ))}
          </Card>
        </div>
        <div className="srpt-column">
          <Card className="panel">
            <Heading icon={ShieldCheck} title={m.release} href="#/upatches" action={m.patches} />
            <div className="srpt-publication">
              <Badge tone={patches.signed ? "good" : "idle"}>{status}</Badge>
              {patches.generation !== null && m.generation.replace("{n}", patches.generation)}
            </div>
            <Facts
              rows={[
                [m.published, patches.published],
                [m.observe, patches.observing],
                [m.enforce, patches.enforcing],
                [m.review, patches.review],
                [m.blocked, patches.blocked],
              ]}
            />
          </Card>
          <Card className="panel">
            <Heading icon={FlaskConical} title={m.checks} href="#/adapters" action={m.adapters} />
            {liveAdapters && isolatedChecks ? (
              <>
                <Facts
                  rows={[
                    [m.confirmed, liveAdapters.confirmed + " / " + liveAdapters.mapped],
                    [
                      m.isolated,
                      isolatedChecks.running
                        ? m.running
                        : isolatedChecks.tested
                          ? isolatedChecks.passed + " / " + isolatedChecks.total
                          : m.pending,
                    ],
                  ]}
                />
                {isolatedChecks.completed && (
                  <small className="srpt-asof">{stamp(isolatedChecks.completed)}</small>
                )}
              </>
            ) : (
              <p className="empty">{m.empty}</p>
            )}
          </Card>
        </div>
      </div>
      {inventory.length > 0 && (
        <Card className="panel srpt-inventory">
          <Heading icon={Boxes} title={m.inventoryOnly} href="#/packages" action={t("nav_packages")} />
          <p className="srpt-sim">{m.inventoryHint}</p>
          <div className="srpt-inventory-grid">
            <ServiceRows rows={inventory} m={m} stamp={stamp} />
          </div>
        </Card>
      )}
      <p className="srpt-note">
        <Info size={15} />
        {m.note}
      </p>
    </div>
  );
}
