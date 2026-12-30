import { DrillBackdrop } from "@appearance";
import { Checkbox } from "@/components/ui/checkbox";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Card } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import { useEffect, useRef, useState } from "react";
import { useLang } from "../i18n.jsx";
import Icon from "./Icon.jsx";
import { rememberSummary } from "../lib/security-report";
import Horizon from "./Horizon.jsx";
import "./RedTeam.css";

// Offline UI exercise. Deliberately has no host field, request client, or launcher.
const messages = {
  zh: {
    badge: "離線演練", warning: "真實攻擊風險", intro: "紅隊驗證涉及真實攻擊，可能造成資料損失或服務中斷。請確認目標主機並非正式服務主機。",
    rule: "本頁僅播放內建模擬資料。若未收到模擬服務回應，演練會自動停止並產生報告。",
    acknowledge: "我已了解風險，確認本次為離線演練。", enter: "進入離線演練", leave: "返回總覽",
    drill: "服務回應演練", hint: "選擇一段內建紀錄，檢視停止時機與報告內容。", scenario: "模擬情境",
    missing: "服務失去回應", normal: "服務持續回應", start: "播放模擬紀錄", stop: "停止演練", replay: "重新選擇情境",
    ok: "收到模擬回應", lost: "未收到模擬回應", done: "演練完成", aborted: "已手動停止",
    halted: "回應中斷，已自動停止", running: "正在播放模擬紀錄", record: "離線演練報告", saved: "報告已產生，可在本分頁的「安全報告」查看摘要。", export: "下載報告",
    timestamp: "時間", status: "狀態", network: "對外驗證請求", data: "內建資料", reportTitle: "紅隊驗證 · 離線演練報告",
    disclaimer: "本報告使用模擬資料，未連線至任何目標主機，無法用於判定實際防護成效。", time: "演練開始", end: "演練結束",
  },
  en: {
    badge: "Offline simulation", warning: "Real attack risk", intro: "Real red team exercises can cause data loss or interrupt services. Confirm that the target is separate from production hosts.",
    rule: "This page only replays built-in examples. A missing simulated response stops playback and generates a report.",
    acknowledge: "I understand the risk and confirm this is an offline simulation.", enter: "Enter simulation", leave: "Back to overview",
    drill: "Service response simulation", hint: "Select an example to review stop conditions and the resulting report.", scenario: "Scenario",
    missing: "Service stops responding", normal: "Service remains responsive", start: "Play sample", stop: "Stop playback", replay: "Change scenario",
    ok: "Simulated response received", lost: "No simulated response", done: "Simulation complete", aborted: "Stopped manually",
    halted: "No response. Automatically stopped.", running: "Playing sample", record: "Offline report", saved: "See the summary under Security report in this tab.", export: "Download report",
    timestamp: "Time", status: "Status", network: "Target requests", data: "Built-in data", reportTitle: "Red team · Offline simulation report",
    disclaimer: "Simulated data only. No target hosts were contacted. This report cannot measure real-world protection.", time: "Started", end: "Ended",
  },
};
const frames = { missing: ["ok", "ok", "lost"], normal: ["ok", "ok", "ok", "ok"] };

function download(run, m) {
  const lines = [m.reportTitle, m.disclaimer, "", m[run.scenario], m[run.result],
    m.time + "  " + new Date(run.start).toISOString(), m.end + "  " + new Date(run.end).toISOString(),
    m.network + "  0", "", ...run.entries.map(e => new Date(e.at).toISOString() + "  " + m[e.kind])];
  const uri = URL.createObjectURL(new Blob(["\uFEFF" + lines.join("\n") + "\n"], { type: "text/plain;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = uri;
  a.download = "dependa-shirudo-offline-" + run.start + ".txt";
  a.click();
  setTimeout(() => URL.revokeObjectURL(uri), 5000);
}

export function RedTeam() {
  const { lang, clock, t } = useLang();
  const m = messages[lang] || messages.zh;
  const [accepted, setAccepted] = useState(false);
  const [entered, setEntered] = useState(false);
  const [scenario, setScenario] = useState("missing");
  const [run, setRun] = useState(null);
  const heading = useRef(null);

  useEffect(() => {
    if (run?.result) rememberSummary(run);
  }, [run]);

  useEffect(() => {
    if (entered) heading.current?.focus({ preventScroll: true });
  }, [entered]);

  useEffect(() => {
    if (!run || run.result) return;
    const timer = setTimeout(() => {
      const tape = frames[run.scenario];
      const kind = tape[run.entries.length];
      const at = Date.now();
      const entries = [...run.entries, { kind, at }];
      const result = kind === "lost" ? "halted" : entries.length === tape.length ? "done" : null;
      setRun(previous => previous === run ? { ...run, entries, result, end: result ? at : null } : previous);
    }, 850);
    return () => clearTimeout(timer);
  }, [run]);

  return (
    <section className="rt-view" aria-labelledby="rt-head">
      <DrillBackdrop><Horizon /></DrillBackdrop>
      <div className="rt-shade" aria-hidden="true" />
      <Card className="rt-box">
        <div className="rt-tag"><i />{m.badge}</div>
        {!entered ? (
          <div className="rt-gate">
            <div className="rt-symbol"><Icon name="alert" size={32} /></div>
            <h2 id="rt-head">{m.warning}</h2>
            <p>{m.intro}</p>
            <div className="rt-note"><Icon name="info" size={17} /><span>{m.rule}</span></div>
            <Label className="rt-confirm" htmlFor="rt-confirm">
              <Checkbox id="rt-confirm" checked={accepted} onCheckedChange={value => setAccepted(value === true)} />
              <span>{m.acknowledge}</span>
            </Label>
            <div className="rt-actions">
              <Button className="rt-primary" disabled={!accepted} onClick={() => setEntered(true)}>
                {m.enter}<Icon name="right" size={16} />
              </Button>
              <a href="#/overview">{m.leave}</a>
            </div>
          </div>
        ) : (
          <div>
            <h2 ref={heading} tabIndex={-1} id="rt-head">{run?.result ? m.record : m.drill}</h2>
            {!run ? (
              <>
                <p>{m.hint}</p>
                <fieldset className="rt-scenarios">
                  <legend>{m.scenario}</legend>
                  <RadioGroup value={scenario} onValueChange={setScenario} aria-label={m.scenario}>
                  {Object.keys(frames).map(key => (
                    <Label key={key} htmlFor={"rt-" + key}>
                      <RadioGroupItem id={"rt-" + key} value={key} />
                      {m[key]}
                    </Label>
                  ))}
                  </RadioGroup>
                </fieldset>
                <Button className="rt-primary" onClick={() => setRun({ start: Date.now(), scenario, entries: [] })}>
                  {m.start}<Icon name="right" size={16} />
                </Button>
              </>
            ) : (
              <>
                <p className="rt-result" data-result={run.result} role="status">{m[run.result || "running"]}</p>
                <div className="rt-log">
                  <div><span>{m.timestamp}</span><span>{m.status}</span></div>
                  {run.entries.map(e => <div key={e.at} data-missing={e.kind === "lost"}>
                    <time>{clock(e.at / 1000)}</time><span>{m[e.kind]}</span>
                  </div>)}
                </div>
                {!run.result ? (
                  <Button variant="outline" onClick={() => setRun(r => r?.result ? r : { ...r, result: "aborted", end: Date.now() })}>
                    {m.stop}
                  </Button>
                ) : (
                  <>
                    <div className="rt-note"><Icon name="info" size={17} />{m.saved} {m.disclaimer}</div>
                    <div className="rt-actions">
                      <Button className="rt-primary" onClick={() => download(run, m)}>{m.export}</Button>
                      <a href="#/reports">{t("nav_reports")}</a>
                      <Button variant="ghost" size="sm" className="quiet" onClick={() => setRun(null)}>{m.replay}</Button>
                    </div>
                  </>
                )}
              </>
            )}
          </div>
        )}
      </Card>
      <div className="rt-caption"><span>{m.data}</span><i/>{m.network} <b>0</b></div>
    </section>
  );
}
