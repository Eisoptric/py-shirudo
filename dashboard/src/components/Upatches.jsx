import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { Button } from "@/components/ui/button";
import { useLang } from "../i18n.jsx";
import { short } from "../api.js";
import Badge from "./Badge.jsx";
import { PartialBadge } from "./Coverage.jsx";

export default function Upatches({ tree, soakCalls, soakBy, now, onOpen, onAct, busy, review, groups }) {
  const { t, span } = useLang();
  if (!tree.upatches.length) return <p className="empty">{t("no_upatches")}</p>;
  const shown = review ? tree.upatches.filter((u) => u.review.includes(review)) : tree.upatches;
  return (
    <>
      <nav className="filters" aria-label={t("review")}>
        <a href="#/upatches" className={review ? "chip" : "chip on"}>
          {t("all")} {tree.upatches.length}
        </a>
        {groups.map(({ reason, count }) => (
          <a className={review === reason ? "chip on" : "chip"} key={reason} href={`#/upatches/${reason}`}>
            {t(`review_${reason}`)} {count}
          </a>
        ))}
        {review && !shown.length && <span className="chip on">{t(`review_${review}`)} 0</span>}
      </nav>
      {!shown.length && <p className="empty">{t("review_clear")}</p>}
      <div className="table-wrap upatches" key={review}>
        <Table className="table">
          <TableHeader>
            <TableRow>
              <TableHead>{t("col_upatch")}</TableHead>
              <TableHead>{t("col_target")}</TableHead>
              <TableHead>{t("col_mode")}</TableHead>
              <TableHead className="num">{t("col_hosts")}</TableHead>
              <TableHead className="num">{t("col_hits")}</TableHead>
              <TableHead>{t("col_soak")}</TableHead>
              {onAct && <TableHead></TableHead>}
            </TableRow>
          </TableHeader>
          <TableBody>
            {shown.map((u) => (
              <TableRow key={u.id}>
                <TableCell>
                  {onOpen ? (
                    <Button variant="link" className="link" onClick={() => onOpen(u.id)}>
                      {short(u.id)}
                    </Button>
                  ) : (
                    short(u.id)
                  )}
                  <div className="sub">
                    {u.fixes.filter((f) => f.startsWith("CVE")).join(" ") || u.fixes[0]}
                  </div>
                </TableCell>
                <TableCell>
                  <code>{u.target}</code>
                </TableCell>
                <TableCell>
                  <Badge tone={u.mode === "enforce" ? "good" : "wait"}>
                    {t(u.mode === "enforce" ? "mode_enforce" : "mode_observe")}
                  </Badge>{" "}
                  <PartialBadge partial={u.partial} />
                  {u.not_loaded.length > 0 && <Badge tone="warn">{u.not_loaded.join(", ")}</Badge>}
                </TableCell>
                <TableCell className="num" data-label={t("col_hosts")}>
                  {u.loaded_on}
                  {u.outdated_on > 0 && (
                    <div className="sub wide">{t("outdated_count", { n: u.outdated_on })}</div>
                  )}
                </TableCell>
                <TableCell className="num" data-label={t("col_hits")}>
                  {u.hits == null
                    ? "—"
                    : u.mode === "observe"
                      ? t("rp_would", { n: u.hits })
                      : t("rp_hits", { n: u.hits })}
                </TableCell>
                <TableCell className={u.mode === "observe" ? "" : "no-soak"}>
                  {u.mode === "observe" ? (
                    u.held ? (
                      <>
                        <Badge tone="warn">{t("held")}</Badge>
                        <div className="sub wide">
                          {(u.held.hits ?? u.held.calls) > 0 &&
                            t("held_hits", { n: u.held.hits ?? u.held.calls })}
                          {u.held.faults > 0 && t("held_faults", { n: u.held.faults })}
                          {t("held_look")}
                        </div>
                      </>
                    ) : !u.enforce_at ? (
                      t(u.enforces_by_itself ? "enforce_unseen" : "enforce_manual")
                    ) : (
                      <>
                        {soakBy === "time"
                          ? t("enforce_time", { t: span(u.enforce_at - now) })
                          : t("enforce_calls", { n: u.calls, of: soakCalls })}
                        {soakBy === "both" && u.enforce_at > now && (
                          <div className="sub">{t("enforce_in", { t: span(u.enforce_at - now) })}</div>
                        )}
                        {soakBy === "time" && u.calls != null && (
                          <div className={u.calls ? "sub" : "sub wide warn-text"}>
                            {t(u.calls ? "enforce_seen" : "enforce_untested", { n: u.calls })}
                          </div>
                        )}
                      </>
                    )
                  ) : (
                    "—"
                  )}
                </TableCell>
                {onAct && (
                  <TableCell className="actions">
                    {u.mode === "observe" && (
                      <Button variant="outline" disabled={busy} onClick={() => onAct(u.id, "promote")}>
                        {t("promote")}
                      </Button>
                    )}
                    {u.held && (
                      <Button
                        variant="ghost"
                        size="sm"
                        className="quiet"
                        disabled={busy}
                        onClick={() => onAct(u.id, "resume")}
                      >
                        {t("resume")}
                      </Button>
                    )}
                    <Button
                      variant="ghost"
                      size="sm"
                      className="quiet"
                      disabled={busy}
                      onClick={() => onAct(u.id, "withdraw")}
                    >
                      {t("withdraw")}
                    </Button>
                  </TableCell>
                )}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </>
  );
}
