// Which colour family each outcome and host event is shown in.
export const OUTCOME_TONE = {
  staged_observe: "good", accepted: "good", queued: "wait", to_build: "wait", new: "wait",
  target_not_loaded: "idle", not_reachable: "idle", upgrade_only: "idle", no_fix_released: "idle",
  target_insufficient: "warn", not_accepted: "warn", build_failed: "warn", error: "warn",
};
export const EVENT_TONE = {
  upatch_blocked: "bad", upatch_would_block: "wait", upatch_loaded: "good", upatch_unloaded: "idle",
  upatch_refused: "warn", upatch_pending: "idle", tree_accepted: "good", tree_refused: "bad",
  engine_started: "idle", report_failed: "warn",
};
