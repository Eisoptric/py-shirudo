import { useLang } from "../i18n.jsx";
import Badge from "./Badge.jsx";

// "In part", for a upatch that holds only against what was tested. Nothing
// is shown for one with no gap on record.
export function PartialBadge({ partial }) {
  const { t } = useLang();
  return partial ? <Badge tone="wait"><span title={t("cov_partial_hint")}>{t("cov_partial")}</span></Badge> : null;
}

// What was not tested, one line each. No coverage at all is a gap too: the
// upatch is older than the record, or was written by hand.
export function Gaps({ coverage }) {
  const { t } = useLang();
  if (!coverage) return <div className="sub wide">{t("cov_unknown")}</div>;
  return coverage.gaps.map((gap) => (
    <div className="sub wide" key={`${gap.kind}:${gap.name}`}>{t(`cov_${gap.kind}`)} <code>{gap.name}</code></div>
  ));
}
