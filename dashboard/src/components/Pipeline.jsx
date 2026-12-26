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
    [t("flow_advisories"), total, t("flow_advisories_hint")],
    live ? [t("flow_queued"), inHand, t("flow_queued_live")]
      : [t("flow_queued"), n("queued", "to_build", "new", "error"), t("flow_queued_hint")],
    [t("flow_observing"), observing, t("flow_observing_hint")],
    [t("flow_enforcing"), enforcing, t("flow_enforcing_hint")],
  ];
  const exits = [
    [t("o_target_not_loaded"), n("target_not_loaded")],
    [t("o_not_reachable"), n("not_reachable")],
    [t("o_upgrade_only"), n("upgrade_only", "no_fix_released")],
    [t("o_target_insufficient"), n("target_insufficient")],
    [t("o_not_covered"), n("not_covered")],
    [t("o_not_accepted"), n("not_accepted", "build_failed")],
  ];
  return (
    <section className="panel pipeline">
      <div className="flow">
        {steps.map(([label, value, hint], i) => (
          <div className="flow-step" key={label}>
            <div className="flow-value">{value}</div>
            <div className="flow-label">{label}</div>
            <div className="flow-hint">{hint}</div>
            {i < steps.length - 1 && <div className="flow-arrow" aria-hidden="true">→</div>}
          </div>
        ))}
      </div>
      <div className="exits">
        <span className="exits-title">{t("exits_title")}</span>
        {exits.map(([label, value]) => (
          <span key={label} className="exit"><b>{value}</b> {label}</span>
        ))}
      </div>
    </section>
  );
}
