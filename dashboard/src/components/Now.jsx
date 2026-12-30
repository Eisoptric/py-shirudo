import { Card, CardTitle } from "@/components/ui/card";
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { useLang } from "../i18n.jsx";
import Icon from "./Icon.jsx";
import Badge from "./Badge.jsx";

// The pipeline's steps in the order an advisory goes through them.
const STAGES = ["waiting_for_triage", "triage", "source_triage", "waiting_to_build", "building", "forging"];
const WAITING = new Set(["waiting_for_triage", "waiting_to_build"]);
const TONE = { triage: "wait", source_triage: "wait", building: "shield", forging: "shield" };

// What the pipeline says it is doing, line by line, in the page's language.
const SAID = [
  [/^scout: red attacks the unpatched function/, () => "偵察：紅隊攻擊未修補的函式"],
  [/^scout: (\d+) of (\d+) exploit variant\(s\) kept.*?(\d+) of (\d+) ordinary/, (m) => `偵察完成：保留 ${m[1]}/${m[2]} 個攻擊變體、${m[3]}/${m[4]} 個正常輸入`],
  [/^round (\d+): blue writes a candidate from feedback/, (m) => `第 ${m[1]} 輪：藍隊依回饋重寫候選`],
  [/^round (\d+): blue writes a candidate/, (m) => `第 ${m[1]} 輪：藍隊撰寫候選`],
  [/^round (\d+): passes all known checks; red attacks \(blackbox\)/, (m) => `第 ${m[1]} 輪：通過已知檢查，紅隊黑箱攻擊中`],
  [/^round (\d+): passes all known checks; red attacks \(whitebox\)/, (m) => `第 ${m[1]} 輪：通過已知檢查，紅隊白箱攻擊中`],
  [/^round (\d+): held; it sits the exam/, (m) => `第 ${m[1]} 輪：守住了，進行結業考`],
  [/^round (\d+): held \((\d+) black-box attempts\)/, (m) => `第 ${m[1]} 輪：黑箱守住（${m[2]} 次嘗試）`],
  [/^round (\d+): held \((\d+) attempts, (\d+)\/(\d+) clean rounds\)/, (m) => `第 ${m[1]} 輪：白箱守住（${m[2]} 次嘗試，乾淨輪 ${m[3]}/${m[4]}）`],
  [/^round (\d+): red found (\d+) bypass\(es\), (\d+) false positive/, (m) => `第 ${m[1]} 輪：紅隊找到 ${m[2]} 個繞過、${m[3]} 個誤殺`],
  [/^round (\d+): fails (\d+) known check/, (m) => `第 ${m[1]} 輪：${m[2]} 項已知檢查沒過`],
  [/^round (\d+): gate rejected it/, (m) => `第 ${m[1]} 輪：規則檢查退回`],
  [/^round (\d+): changes (\d+) ordinary call/, (m) => `第 ${m[1]} 輪：改到同套件其他函式的 ${m[2]} 個正常呼叫`],
  [/^round (\d+): exam passed: stopped (\d+) of (\d+).*?left (\d+) of (\d+)/, (m) => `第 ${m[1]} 輪：結業考通過（攻擊 ${m[2]}/${m[3]}、正常 ${m[4]}/${m[5]}）`],
  [/^round (\d+): exam failed: stopped (\d+) of (\d+).*?left (\d+) of (\d+)/, (m) => `第 ${m[1]} 輪：結業考沒過（攻擊 ${m[2]}/${m[3]}、正常 ${m[4]}/${m[5]}）`],
  [/^oracle attempt (\d+): a model writes the oracle/, (m) => `判定器第 ${m[1]} 次：模型撰寫中`],
  [/^oracle attempt (\d+): validated on both releases/, (m) => `判定器第 ${m[1]} 次：兩個版本都驗證通過`],
  [/^oracle attempt (\d+): (\d+) problem/, (m) => `判定器第 ${m[1]} 次：有 ${m[2]} 個問題，重寫`],
  [/^installing (.+)/, (m) => `安裝 ${m[1]}`],
];

function said(line, lang) {
  if (!line || lang !== "zh") return line;
  for (const [pattern, words] of SAID) {
    const match = line.match(pattern);
    if (match) return words(match);
  }
  return line;
}

export default function Now({ scan, now }) {
  const { t, span, lang } = useLang();
  const items = scan.progress || [];
  const count = (stage) => items.filter((item) => item.stage === stage).length;
  const active = items.filter((item) => !WAITING.has(item.stage));
  const waiting = items.filter((item) => WAITING.has(item.stage));

  return (
    <Card className="panel now">
      <CardTitle>
        <Icon name="activity" size={19} />{t("now")}
        {scan.running && <span className="pulse" aria-hidden="true" />}
        <span className="now-state">
          {scan.running ? t("now_running", { t: span(now - scan.pass_started), n: scan.calls_now ?? 0 })
            : scan.next_at ? t("now_idle", { t: span(Math.max(0, scan.next_at - now)) }) : t("now_idle_unscheduled")}
        </span>
      </CardTitle>

      <ol className="track">
        {STAGES.map((stage) => (
          <li key={stage} className={`${count(stage) ? "has" : ""} ${WAITING.has(stage) ? "waits" : "works"}`}>
            <b>{count(stage)}</b>
            <span>{t(`stage_${stage}`)}</span>
          </li>
        ))}
      </ol>

      {active.length > 0 && (
        <div className="table-wrap"><Table className="table now-table records">
          <TableHeader>
            <TableRow><TableHead>{t("col_advisory")}</TableHead><TableHead>{t("col_target")}</TableHead><TableHead>{t("now_stage")}</TableHead>
              <TableHead>{t("now_doing")}</TableHead><TableHead className="num">{t("now_for")}</TableHead></TableRow>
          </TableHeader>
          <TableBody>
            {active.map((item) => (
              <TableRow key={item.id}>
                <TableCell>
                  <b>{item.id}</b>
                  {item.also?.length > 0 && <span className="sub"> +{item.also.length}</span>}
                  <div className="sub">{item.package} {item.version}</div>
                </TableCell>
                <TableCell data-label={t("col_target")}>{item.target ? <code>{item.target}</code> : "—"}</TableCell>
                <TableCell data-label={t("now_stage")}><Badge tone={TONE[item.stage] || "idle"}>{t(`stage_${item.stage}`)}</Badge></TableCell>
                <TableCell className="now-doing" data-label={t("now_doing")}>{said(item.doing, lang) || t(`doing_${item.stage}`)}</TableCell>
                <TableCell className="num" data-label={t("now_for")}>{span(Math.max(0, now - item.since))}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table></div>
      )}

      {waiting.length > 0 && (
        <p className="now-waiting">
          <span className="sub">{t("now_waiting", { n: waiting.length })}</span>
          {waiting.slice(0, 24).map((item) => <code key={item.id} title={`${item.package} ${item.version}`}>{item.id}</code>)}
          {waiting.length > 24 && <span className="sub"> +{waiting.length - 24}</span>}
        </p>
      )}
      {scan.running && items.length === 0 && <p className="empty">{t("now_looking")}</p>}
    </Card>
  );
}
