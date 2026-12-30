"""Two audits a person can ask for. Neither builds nor changes anything.

    source triage report   for every triaged advisory, does an application
                           that sent its source reach the function? Answers
                           the pipeline already has are reused; the rest
                           cost one model call each.
    neighbour check        does any accepted upatch change the ordinary
                           calls of another guarded function of its package?
                           Sandbox only: no model.
"""

import os
from concurrent.futures import ThreadPoolExecutor

from depend_shirudo_op.application import forge, publish, reach
from depend_shirudo_op.application.scan import Work, workers
from depend_shirudo_op.domain.case import Case
from depend_shirudo_op.domain.outcome import payload_key
from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure import osv

# Outcomes of a finding for which a case was built.
BUILT = ("staged_observe", "accepted", "not_covered", "not_accepted", "target_insufficient",
         "build_failed")


def source_triage_report(options, model):
    """``{"rows": [...], "counts": {...}, "built_but_unreachable": n,
    "calls": n}``, or ``{"error": ...}`` when no process sent its source."""
    work = Work(options.work)
    applications = reach.applications(options.inventory, options.sources)
    if not any(application["source"] for application in applications):
        return {"error": "no process has sent its source (set DEPEND_SHIRUDO_SEND_SOURCE=1 on a target)"}
    triaged = [(key, record) for key, record in sorted(work.triage.items())
               if record.get("outcome") == "to_build" and (record.get("triage") or {}).get("target")]

    import threading

    keyed = []
    for key, record in triaged:
        finding = {"package": record["package"], "version": key.rpartition("==")[2]}
        keyed.append((key, finding, record))

    def with_advisory(item):
        """The advisory's text is needed only for what is not answered yet."""
        key, finding, record = item
        try:
            finding["advisory"] = osv.get(record["advisory"], record["package"])
        except Exception:
            finding["advisory"] = {"id": record["advisory"], "aliases": [], "summary": "",
                                   "details": ""}
        return item

    with ThreadPoolExecutor(8) as pool:
        keyed = list(pool.map(with_advisory, keyed))
    verdicts_of = reach.verdicts_for(keyed, applications, work.reach, model, threading.Lock(),
                                     workers(options.jobs or 8, len(keyed) or 1))
    work.save("reach_cache.json", work.reach)
    assessed = [(key, record, verdicts_of[key] or []) for key, _, record in keyed]

    rows = []
    counts = {}
    built_but_unreachable = 0
    for key, record, verdicts in assessed:
        outcome = work.results.get(key, {}).get("outcome") or work.state.get(key) or "-"
        if not verdicts:
            verdict, entry, reason = "module not loaded", "", ""
        else:
            decisive = _most_reachable(verdicts)
            verdict = decisive["verdict"]
            entry = decisive.get("entry", "")
            reason = decisive.get("reason", "")
            if verdict == reach.UNREACHABLE and outcome in BUILT:
                built_but_unreachable += 1
        counts[verdict] = counts.get(verdict, 0) + 1
        rows.append({"advisory": record["advisory"], "package": record["package"],
                     "target": record["triage"]["target"], "outcome": outcome,
                     "verdict": verdict, "entry": entry, "reason": reason})
    return {"rows": rows, "counts": counts, "built_but_unreachable": built_but_unreachable,
            "calls": model.usage["calls"]}


def _most_reachable(verdicts):
    """Of several applications' verdicts, the one that decides: reachable
    before unsure before unreachable."""
    for wanted in (reach.REACHABLE, reach.UNSURE):
        for verdict in verdicts:
            if verdict["verdict"] == wanted:
                return verdict
    return verdicts[0]


def neighbour_check(options, runner, at_once=6):
    """``{"checked": n, "at_fault": [{"upatch", "target", "mode", "changes":
    [{"what", "count", "example", "detail"}]}]}``."""
    cases_directory = os.path.join(options.work, "cases")
    published = {}
    if options.tree:
        for upatch in publish.load_tree(options.tree, None).desired().values():
            published[upatch.id] = upatch.mode

    checks = []
    names = sorted(os.listdir(cases_directory)) if os.path.isdir(cases_directory) else []
    for name in names:
        try:
            case = Case(os.path.join(cases_directory, name))
        except ForgeError:
            continue
        patch = forge.accepted_patch(case.directory)
        if patch:
            checks.append((case, patch, forge.neighbours_of(case, cases_directory)))

    def check(item):
        case, patch, neighbours = item
        hints = {}
        failures = forge.changed_for_neighbours(case, patch, neighbours, runner, hints)
        return case, failures, hints

    at_fault = []
    with ThreadPoolExecutor(at_once) as pool:
        for case, failures, hints in pool.map(check, checks):
            if not failures:
                continue
            by_function = {}
            for failure in failures:
                what = hints.get(payload_key(failure["payload"]), "an ordinary call")
                by_function.setdefault(what, []).append(failure)
            changes = [{"what": what, "count": len(group), "example": group[0]["payload"],
                        "detail": group[0]["detail"]}
                       for what, group in sorted(by_function.items())]
            at_fault.append({"upatch": case.id, "target": case.target,
                             "mode": published.get(case.id, "not published"),
                             "changes": changes})
    return {"checked": len(checks), "at_fault": at_fault}
