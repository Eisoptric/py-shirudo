import { AppearanceSettings, DashboardBackdrop } from "@appearance";
import { useEffect, useState } from "react";
import { BRAND, useLang } from "../i18n.jsx";
import Brand from "./Brand.jsx";
import Icon from "./Icon.jsx";

import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarTrigger,
  useSidebar,
} from "@/components/ui/sidebar";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Separator } from "@/components/ui/separator";

const groups = [
  [
    "nav_monitor",
    [
      ["overview", "overview"],
      ["scans", "scan"],
      ["activity", "activity"],
    ],
  ],
  [
    "nav_manage",
    [
      ["services", "server"],
      ["adapters", "layers"],
      ["dependencies", "network"],
      ["advisories", "alert"],
      ["upatches", "shield"],
      ["redteam", "flag"],
      ["reports", "report"],
    ],
  ],
];

const pages = new Set([
  ...groups.flatMap(([, links]) => links.map(([id]) => id)),
  "packages",
  "tools",
  "settings",
]);
export const reviewReasons = ["held", "manual", "unconfirmed"];

// Only public section and filter names enter the URL. Search terms, instance
// names and credentials stay in this tab's memory.
export function readRoute() {
  const [name, filter] = window.location.hash.slice(2).split("/");
  const page = pages.has(name) ? name : "overview";
  const review = page === "upatches" && reviewReasons.includes(filter) ? filter : "";
  return { page, review };
}

function SideRail({ admin, page, scan, tree, advisories, error, onHelp, lock }) {
  const { t } = useLang();
  const { isMobile, open, setOpenMobile } = useSidebar();
  const close = () => setOpenMobile(false);
  const active = page === "packages" ? "dependencies" : page;
  const counts = {
    advisories: advisories.length,
    upatches: tree.upatches.filter((u) => u.review.length > 0).length,
  };

  useEffect(() => {
    setOpenMobile(false);
  }, [page, setOpenMobile]);
  return (
    <Sidebar className="sidebar" title={t("menu")} collapsible="icon">
      <SidebarHeader className="side-head">
        <a className="brand" href="#/overview" onClick={close} aria-label={BRAND}>
          <Brand compact={!isMobile && !open} />
        </a>
        {isMobile && (
          <Button variant="ghost" size="icon" onClick={close} aria-label={t("close")}>
            <Icon name="close" />
          </Button>
        )}
      </SidebarHeader>
      <SidebarContent>
        <nav className="side-nav" aria-label={t("menu")}>
          {groups.map(([heading, links]) => (
            <SidebarGroup key={heading} className="nav-group">
              <SidebarGroupLabel className="nav-label">{t(heading)}</SidebarGroupLabel>
              <SidebarMenu>
                {links.map(([name, icon]) => {
                  const label = t(`nav_${name}`);
                  return (
                    <SidebarMenuItem key={name}>
                      <SidebarMenuButton asChild isActive={name === active} tooltip={label}>
                        <a
                          href={`#/${name}`}
                          aria-current={name === active ? "page" : undefined}
                          aria-label={label}
                          onClick={close}
                        >
                          <Icon name={icon} />
                          <span>{label}</span>
                          {counts[name] > 0 && (
                            <Badge variant="secondary" className="nav-count">
                              {counts[name]}
                            </Badge>
                          )}
                          {name === "scans" && scan.running && <i className="dot on" />}
                        </a>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  );
                })}
              </SidebarMenu>
            </SidebarGroup>
          ))}
          <SidebarGroup className="nav-group utilities">
            <Separator />
            <SidebarMenu>
              {(admin ? ["tools", "settings"] : AppearanceSettings ? ["settings"] : []).map((name) => (
                <SidebarMenuItem key={name}>
                  <SidebarMenuButton asChild isActive={page === name} tooltip={t(name)}>
                    <a
                      href={`#/${name}`}
                      aria-label={t(name)}
                      aria-current={page === name ? "page" : undefined}
                      onClick={close}
                    >
                      <Icon name={name} />
                      <span>{t(name)}</span>
                    </a>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
              <SidebarMenuItem>
                <SidebarMenuButton
                  type="button"
                  aria-haspopup="dialog"
                  tooltip={t("help")}
                  aria-label={t("help")}
                  onClick={() => {
                    close();
                    onHelp();
                  }}
                >
                  <Icon name="help" />
                  <span>{t("help")}</span>
                </SidebarMenuButton>
              </SidebarMenuItem>
            </SidebarMenu>
          </SidebarGroup>
        </nav>
      </SidebarContent>
      <SidebarFooter className="operator">
        <div className="operator-details">
          <strong>
            <i className={error ? "dot down" : "dot on"} />
            {t(admin ? "viewer_admin" : "viewer_guest")}
          </strong>
          <small>{error ? t(error) : window.location.host}</small>
        </div>
        <Button variant="ghost" size="icon-sm" aria-label={t("sign_out")} title={t("sign_out")} onClick={lock}>
          <Icon name="logout" />
        </Button>
      </SidebarFooter>
    </Sidebar>
  );
}

function StatusBar({ load, now, admin }) {
  const { t, clock, lang, setLang } = useLang();
  const { isMobile, open, openMobile } = useSidebar();
  const label = t(isMobile ? "menu" : open ? "collapse_nav" : "expand_nav");
  return (
    <header className="bar">
      <SidebarTrigger
        className="toggle-nav"
        aria-label={label}
        title={label}
        aria-haspopup={isMobile ? "dialog" : undefined}
        aria-expanded={isMobile ? openMobile : open}
      />
      <Separator orientation="vertical" className="bar-rule" />
      {isMobile ? <Brand /> : <span className="brand-sub">{t("system_name")}</span>}
      {!isMobile && !admin && <Badge variant="secondary">{t("viewer_guest")}</Badge>}
      <Button
        variant="ghost"
        className="refresh"
        onClick={load}
        aria-label={t("refresh")}
        title={t("refresh")}
      >
        <span className="updated">
          {t("last_update")} {clock(now)}
        </span>
        <Icon name="refresh" size={16} />
      </Button>
      <div className="lang" role="group" aria-label="Language">
        {["zh", "en"].map((code) => (
          <Button
            key={code}
            variant="ghost"
            size="sm"
            aria-pressed={lang === code}
            onClick={() => setLang(code)}
          >
            {code === "zh" ? "中文" : "EN"}
          </Button>
        ))}
      </div>
    </header>
  );
}

export default function Navigation({ page, load, now, children, ...props }) {
  const [open, setOpen] = useState(() => {
    try {
      return localStorage.getItem("depend-shirudo.sidebar") !== "collapsed";
    } catch {
      return true;
    }
  });
  function remember(next) {
    setOpen(next);
    try {
      localStorage.setItem("depend-shirudo.sidebar", next ? "open" : "collapsed");
    } catch {
      /* keep the selection for this session */
    }
  }
  return (
    <SidebarProvider
      open={open}
      onOpenChange={remember}
      className={open ? "workspace" : "workspace collapsed"}
    >
      <SideRail page={page} {...props} />
      <SidebarInset className="dashboard">
        <DashboardBackdrop page={page} />
        <StatusBar load={load} now={now} admin={props.admin} />
        <div className="page" data-page={page}>
          {children}
        </div>
      </SidebarInset>
    </SidebarProvider>
  );
}
