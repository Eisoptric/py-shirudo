import { useRef, useState } from "react";
import { AppearanceSettings } from "@appearance";
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  ArrowUpRight,
  BookOpen,
  ChartColumn,
  ChevronRight,
  CircleHelp,
  FileText,
  Info,
  Layers,
  ListTree,
  MonitorCog,
  Search,
  Server,
  Settings2,
  X,
} from "lucide-react";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Card } from "@/components/ui/card";
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { HELP } from "../help";
import { topics, research, measures } from "../helpQuestions";
import { BRAND, useLang } from "../i18n";
import "./Help.css";

const guides = ["start", "flow", "read", "status", "use", "operate", "limits"];
const sections = { faq: CircleHelp, guide: BookOpen, study: ChartColumn, about: MonitorCog };
const shortcuts = { services: Server, dependencies: ListTree, adapters: Layers, settings: Settings2 };
const words = {
  zh: {
    title: "說明中心",
    intro: "搜尋常見問題、操作指南與實驗數據",
    faq: "常見問題",
    guide: "操作指南",
    study: "實驗數據",
    about: "系統資訊",
    quick: "快速前往",
    live: "目前環境",
    reports: "有回報的服務",
    copies: "在線副本",
    passed: "隔離演練通過",
    release: "已發佈修補",
    preview: "研究預覽版",
    clear: "清除搜尋",
    none: "找不到相關說明",
    retry: "試試「熱替換」、「誤擋」或「300 次」。",
    results: "搜尋結果",
    back: "返回搜尋結果",
    all: "全部指南",
    details: "顯示本機技術資訊",
    privacy: "包含本機目錄與程序資訊，公開展示前請先收合。",
    offline: "演練與上線分開計算。請在跨語言轉接器頁面確認各服務的實際載入狀態。",
  },
  en: {
    title: "Help center",
    intro: "Search questions, guides and research results",
    faq: "FAQs",
    guide: "Guides",
    study: "Research",
    about: "System",
    quick: "Quick links",
    live: "Current environment",
    reports: "Reporting services",
    copies: "Online replicas",
    passed: "Isolated checks passed",
    release: "Published patches",
    preview: "Research preview",
    clear: "Clear search",
    none: "No matching topics",
    retry: "Try “hot swap”, “false positive” or “300 calls”.",
    results: "Search results",
    back: "Back to results",
    all: "All guides",
    details: "Show local technical details",
    privacy: "Includes local paths and process details. Collapse before sharing your screen.",
    offline:
      "Isolated checks and live deployments are counted separately. See Adapters for each service’s installation status.",
  },
};

const normalize = (s) => s.normalize("NFKC").toLowerCase().replace(/\s+/g, "");
const contains = (parts, query) => normalize(parts.flat(Infinity).join(" ")).includes(query);
const fill = (value, vars) => value.replace(/\{(tree|brand|system)\}/g, (_, token) => vars[token]);

function Article({ blocks, vars }) {
  return blocks.map(([kind, body], i) => {
    if (kind === "dl")
      return (
        <dl key={i}>
          {body.map(([term, value]) => (
            <div key={term}>
              <dt>{term}</dt>
              <dd>{fill(value, vars)}</dd>
            </div>
          ))}
        </dl>
      );
    if (kind === "ul" || kind === "ol") {
      const List = kind;
      return (
        <List key={i}>
          {body.map((item, index) => (
            <li key={index}>{fill(item, vars)}</li>
          ))}
        </List>
      );
    }
    if (kind === "code")
      return (
        <pre key={i} className="code">
          {fill(body, vars)}
        </pre>
      );
    if (kind === "h") return <h4 key={i}>{fill(body, vars)}</h4>;
    return <p key={i}>{fill(body, vars)}</p>;
  });
}

function Environment({ state, m }) {
  const { targets, adapters, tree } = state;
  const services = new Set(targets.map((t) => t.service)).size;
  const rows = [
    [m.reports, services],
    [m.copies, targets.filter((t) => t.online).length + " / " + targets.length],
    [m.release, tree.upatches.length],
  ];
  if (adapters?.runtimes?.length)
    rows.push([
      m.passed,
      adapters.runtimes.filter((r) => r.verified).length + " / " + adapters.runtimes.length,
    ]);
  return (
    <Card className="hc-env">
      <h3>
        <Activity size={15} aria-hidden="true" />
        {m.live}
      </h3>
      <dl>
        {rows.map(([name, value]) => (
          <div key={name}>
            <dt>{name}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      {adapters && <p>{m.offline}</p>}
    </Card>
  );
}

function Study({ lang }) {
  const copy = research[lang];
  return (
    <article className="hc-study">
      <Badge variant="outline">{copy.scope}</Badge>
      <h3>{copy.title}</h3>
      <p>{copy.intro}</p>
      <Table>
        <TableHeader>
          <TableRow>
            {copy.columns.map((name) => (
              <TableHead key={name}>{name}</TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {measures.map(([n, base, rate], i) => (
            <TableRow key={base}>
              <TableCell>{copy.rows[i]}</TableCell>
              <TableCell>
                {n}/{base}
              </TableCell>
              <TableCell>
                <b>{rate}</b>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <div className="hc-note">
        <Info size={16} aria-hidden="true" />
        <span>{copy.note}</span>
      </div>
      {copy.notes.map(([q, a]) => (
        <section key={q}>
          <h4>{q}</h4>
          <p>{a}</p>
        </section>
      ))}
      <small>{copy.source}</small>
    </article>
  );
}

function About({ state, text, m }) {
  const { span } = useLang();
  const { operator, settings, tree } = state;
  const a = text.about;
  const facts = [
    [a.version, BRAND + " " + operator.version],
    ...(settings.model ? [[a.model, settings.model + " (" + settings.backend + ")"]] : []),
    [a.interval, span(operator.interval)],
    [
      a.soak,
      operator.soak == null
        ? a.never
        : a.soak_is[operator.soak_by ?? "time"](span(operator.soak), operator.soak_calls),
    ],
    [a.jobs, operator.jobs || a.unlimited],
    [a.budget, operator.budget || a.unlimited],
  ];
  const details = [
    [a.url, window.location.origin],
    [a.tree, window.location.origin + "/tree"],
    [a.key, tree.signed ? operator.key : a.unsigned],
    [a.data, operator.data],
    [a.pid, operator.pid],
  ];
  const list = (rows) => (
    <dl className="hc-facts">
      {rows.map(([title, value]) => (
        <div key={title}>
          <dt>{title}</dt>
          <dd>{String(value)}</dd>
        </div>
      ))}
    </dl>
  );
  return (
    <div className="hc-about">
      <h3>Operator</h3>
      {list(facts)}
      {state.viewer?.role === "admin" && <details>
        <summary>{m.details}</summary>
        <p>{m.privacy}</p>
        {list(details)}
      </details>}
      <h4>{a.docs}</h4>
      <p>{a.docsText}</p>
    </div>
  );
}

function ResultsButton({ title, caption, onClick }) {
  return (
    <Button variant="ghost" className="hc-doc-link" onClick={onClick}>
      <FileText aria-hidden="true" />
      <span>
        {title}
        {caption && <small>{caption}</small>}
      </span>
      <ChevronRight aria-hidden="true" />
    </Button>
  );
}

export default function Help({ state, onClose }) {
  const { lang, t } = useLang();
  const text = HELP[lang],
    m = words[lang];
  const [tab, setTab] = useState("faq");
  const [guide, setGuide] = useState(null);
  const [search, setSearch] = useState("");
  const [prior, setPrior] = useState("");
  const origin = useRef(document.activeElement);
  const searchRef = useRef(null);
  const area = useRef(null);
  const key = normalize(search.trim());
  const vars = { tree: window.location.origin + "/tree", brand: BRAND, system: t("system_name") };

  const groups = topics
    .map((group) => ({
      ...group,
      entries: group.entries.filter((q) => !key || contains([group.zh, group.en, q.zh, q.en, q.terms], key)),
    }))
    .filter((group) => group.entries.length);
  const articles = key ? guides.filter((id) => contains([text.tabs[id], text[id].map((b) => b[1])], key)) : [];
  const studyHit = key && contains([m.study, Object.values(research[lang]), measures], key);
  const aboutHit =
    key &&
    contains([m.about, BRAND, "Operator", Object.values(text.about).filter((x) => typeof x === "string")], key);
  const count =
    groups.reduce((n, g) => n + g.entries.length, 0) +
    articles.length +
    Number(!!studyHit) +
    Number(!!aboutHit);

  function navigate(next, item = null, remember = false) {
    setPrior(remember ? search : "");
    setGuide(item);
    setTab(next);
    setSearch("");
    requestAnimationFrame(() => {
      area.current?.scrollTo(0, 0);
      area.current?.focus({ preventScroll: true });
    });
  }
  function query(value) {
    setSearch(value);
    setPrior("");
    area.current?.scrollTo(0, 0);
  }
  function clear() {
    query("");
    searchRef.current?.focus();
  }
  const shortcutsPanel = (
    <aside className="hc-side">
      <Environment state={state} m={m} />
      <h3>{m.quick}</h3>
      {Object.entries(shortcuts).filter(([route]) => route !== "settings" || AppearanceSettings || state.viewer?.role === "admin").map(([route, Symbol]) => (
        <Button key={route} variant="ghost" asChild className="hc-route">
          <a href={"#/" + route} onClick={onClose}>
            <Symbol />
            {t("nav_" + route)}
            <ArrowUpRight />
          </a>
        </Button>
      ))}
    </aside>
  );
  const questions = groups.length ? (
    <Accordion key={key} type="single" collapsible defaultValue={groups[0].entries[0].id}>
      {groups.map((group) => (
        <section className="hc-group" key={group.id}>
          <h3>{group[lang]}</h3>
          {group.entries.map((q) => (
            <AccordionItem key={q.id} value={q.id}>
              <AccordionTrigger>{q[lang][0]}</AccordionTrigger>
              <AccordionContent>
                <p>{q[lang][1]}</p>
                {q.route && (q.route !== "settings" || state.viewer?.role === "admin") && (
                  <a className="hc-more" href={"#/" + q.route} onClick={onClose}>
                    {t("nav_" + q.route)}
                    <ArrowUpRight size={14} />
                  </a>
                )}
                {(q.tab || q.guide) && (
                  <Button
                    variant="link"
                    className="hc-more"
                    onClick={() => navigate(q.tab || "guide", q.guide, true)}
                  >
                    {q.guide ? text.tabs[q.guide] : m[q.tab]}
                    <ArrowRight size={14} />
                  </Button>
                )}
              </AccordionContent>
            </AccordionItem>
          ))}
        </section>
      ))}
    </Accordion>
  ) : null;
  const guideLinks = (ids) =>
    ids.map((id) => (
      <ResultsButton
        key={id}
        title={text.tabs[id]}
        caption={key ? m.guide : null}
        onClick={() => navigate("guide", id, true)}
      />
    ));
  const back = prior ? (
    <Button
      className="hc-back"
      variant="ghost"
      size="sm"
      onClick={() => {
        query(prior);
        searchRef.current?.focus();
      }}
    >
      <ArrowLeft />
      {m.back}
    </Button>
  ) : null;
  const results = (
    <>
      <h3 className="hc-count" role="status">
        {m.results} · {count}
      </h3>
      {studyHit && (
        <ResultsButton
          title={m.study}
          caption={research[lang].title}
          onClick={() => navigate("study", null, true)}
        />
      )}
      {aboutHit && (
        <ResultsButton title={m.about} caption="Operator" onClick={() => navigate("about", null, true)} />
      )}
      {questions}
      {guideLinks(articles)}
      {!count && (
        <div className="hc-empty">
          <Search size={24} />
          <h3>{m.none}</h3>
          <p>{m.retry}</p>
          <Button variant="outline" size="sm" onClick={clear}>
            {m.clear}
          </Button>
        </div>
      )}
    </>
  );
  const body = {
    faq: questions,
    study: <Study lang={lang} />,
    about: <About text={text} state={state} m={m} />,
    guide: guide ? (
      <article className="help-text">
        {!prior && (
          <Button className="hc-back" variant="ghost" size="sm" onClick={() => navigate("guide")}>
            <ArrowLeft />
            {m.all}
          </Button>
        )}
        <h3 className="help-title">{text.tabs[guide]}</h3>
        <Article blocks={text[guide]} vars={vars} />
      </article>
    ) : (
      <div className="hc-guides">{guideLinks(guides)}</div>
    ),
  };
  return (
    <Dialog
      open
      onOpenChange={(value) => {
        if (!value) onClose();
      }}
    >
      <DialogContent
        className="help-center"
        showCloseButton={false}
        onOpenAutoFocus={(event) => {
          event.preventDefault();
          if (window.matchMedia("(pointer:fine)").matches) searchRef.current?.focus({ preventScroll: true });
          else area.current?.focus({ preventScroll: true });
        }}
        onCloseAutoFocus={(event) => {
          event.preventDefault();
          const el = origin.current;
          (el?.isConnected && el !== document.body ? el : document.querySelector(".toggle-nav"))?.focus({
            preventScroll: true,
          });
        }}
        onKeyDown={(event) => {
          if (event.key === "/" && event.target !== searchRef.current && !event.metaKey && !event.ctrlKey) {
            event.preventDefault();
            searchRef.current?.focus();
          }
        }}
      >
        <DialogHeaderArea m={m} title={t("close")} />
        <div className="hc-search">
          <Search size={17} aria-hidden="true" />
          <Input
            ref={searchRef}
            value={search}
            type="search"
            autoComplete="off"
            placeholder={m.intro}
            aria-label={m.intro}
            onChange={(e) => query(e.target.value)}
          />
          {search ? (
            <Button variant="ghost" size="icon-xs" onClick={clear} aria-label={m.clear}>
              <X />
            </Button>
          ) : (
            <kbd aria-hidden="true">/</kbd>
          )}
        </div>
        <Tabs value={tab} onValueChange={(next) => navigate(next)} className="hc-tabs">
          <TabsList variant="line" className="hc-nav" aria-label={m.title}>
            {Object.entries(sections).map(([id, Symbol]) => (
              <TabsTrigger
                key={id}
                value={id}
                onClick={() => {
                  if (id === tab && (key || guide || prior)) navigate(id);
                }}
              >
                <Symbol />
                {m[id]}
              </TabsTrigger>
            ))}
          </TabsList>
          <div className="hc-scroll" ref={area} tabIndex={-1}>
            <TabsContent value={tab} className="hc-content">
              <div className="hc-main" key={key ? "search" : tab}>
                {key ? (
                  results
                ) : (
                  <>
                    {back}
                    {body[tab]}
                  </>
                )}
              </div>
              {shortcutsPanel}
            </TabsContent>
          </div>
        </Tabs>
        <footer className="hc-footer">
          <span>
            {BRAND} · v{state.operator.version}
          </span>
          <span>
            <kbd>Esc</kbd>
            {t("close")}
          </span>
        </footer>
      </DialogContent>
    </Dialog>
  );
}

function DialogHeaderArea({ m, title }) {
  return (
    <header className="hc-header">
      <img src="/depend-shirudo.svg" width="30" height="34" alt="" />
      <DialogTitle>{m.title}</DialogTitle>
      <DialogDescription className="sr-only">{m.intro}</DialogDescription>
      <Badge variant="secondary">{m.preview}</Badge>
      <DialogClose asChild>
        <Button variant="ghost" size="icon-sm" aria-label={title}>
          <X />
        </Button>
      </DialogClose>
    </header>
  );
}
