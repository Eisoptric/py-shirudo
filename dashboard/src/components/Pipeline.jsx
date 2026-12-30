import { Card, CardTitle } from "@/components/ui/card";
import Icon from "./Icon.jsx";
import { useLang } from "../i18n.jsx";

// While a pass runs, what is waiting to be built is what that pass has in
// hand: the saved results catch up only when a step ends. Otherwise the
// saved results are all there is.
export default function Pipeline({ counts, tree, scan }) {
  const { t } = useLang();
  const n = (...keys) => keys.reduce((sum, k) => sum + (counts[k] || 0), 0);
  const observing = tree.upatches.filter((u) => u.mode === "observe").length;
  const enforcing = tree.upatches.filter((u) => u.mode === "enforce").length;
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const inHand = (scan?.progress || []).length;
  const live = Boolean(scan?.running && inHand);
  const steps = [
    ["alert", t("flow_advisories"), total, t("flow_advisories_hint")],
    live ? ["layers", t("flow_queued"), inHand, t("flow_queued_live")]
      : ["layers", t("flow_queued"), n("queued", "to_build", "new", "error"), t("flow_queued_hint")],
    ["eye", t("flow_observing"), observing, t("flow_observing_hint")],
    ["shield", t("flow_enforcing"), enforcing, t("flow_enforcing_hint")],
  ];
  const exits = [
    [t("o_target_not_loaded"), n("target_not_loaded")],
    [t("o_not_reachable"), n("not_reachable")],
    [t("o_upgrade_only"), n("upgrade_only", "no_fix_released")],
    [t("o_target_insufficient"), n("target_insufficient")],
    [t("o_not_covered"), n("not_covered")],
    [t("o_not_accepted"), n("not_accepted", "build_failed")],
  ];
  const largestExit = Math.max(1, ...exits.map(([, value]) => value));

  return (
    <div className="grid pipeline">
      <Card className="panel">
        <CardTitle><Icon name="pipeline" size={19} />{t("pipeline")}</CardTitle>
        <ol className="flow">
          {steps.map(([icon, label, value, hint]) => (
            <li key={icon}>
              <span className="flow-node"><Icon name={icon} size={23} /></span>
              <b>{value}</b>
              <span className="flow-label">{label}</span>
              <span className="flow-hint">{hint}</span>
            </li>
          ))}
        </ol>
      </Card>
      <Card className="panel exits">
        <CardTitle><Icon name="list" size={19} />{t("exits_title")}</CardTitle>
        {exits.map(([label, value]) => (
          <div key={label} className="exit">
            <span>{label}</span>
            <progress value={value} max={largestExit} aria-hidden="true" />
            <b>{value}</b>
          </div>
        ))}
      </Card>
    </div>
  );
}
