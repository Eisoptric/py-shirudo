"""From observing to enforcing, without a person.

A upatch is promoted when all of this holds. ``promote_by`` says whether the
first, the second or both of the first two are asked for; both is the default:

- the function it guards was really called while processes observed it, at
  least ``promote_calls`` times over all of them. A upatch nobody's traffic
  reached has shown nothing. By time alone it enforces all the same: that is
  what choosing it means, and a notice says so when it happens;
- processes have been seen to run it for ``promote_after`` seconds (15 minutes
  unless the operator was told otherwise; ``None`` leaves every promotion to
  a person), so that a burst of calls is not enough either. The clock starts
  with the first report of exactly that payload, not when it was staged, and
  starts again when every process that ran it is gone;
- no process reports that it could not load it, or that its circuit breaker
  tripped;
- it would not have refused a single call, and did not fail by itself.

300 calls is the default because of what none in 300 says: with 95%
confidence fewer than 1 call in 100 like these would be refused (the rule of
three, 3/n). It takes 3,000 to say 1 in 1,000. It says nothing about calls
unlike these.

From here an attack and a false positive look the same, so one call it would
have refused is enough to hold it: it stays in observe mode, and the hold is
written down, because the count is gone when the process is. A person then
enforces it, withdraws it, or resumes: what was reported so far is set aside
and the observation starts again. One more holds it again.
"""

import os
import time

from depend_shirudo_op.application import notices, publish
from depend_shirudo_op.infrastructure import json_files, reports

OBSERVED = "observed.json"      # upatch id -> the payload, since when a process runs it, its calls
HELD = "held.json"              # upatch id -> the payload, why it is held, what a person set aside


def promote_soaked(args, log, quiet=False):
    """Make the observe-mode upatches that are ready enforce. With ``quiet``
    only promotions and new holds are reported: the operator service calls
    this often."""
    if args.promote_after is None or not args.tree:
        return
    if quiet:
        report = _only_changes(log)
    else:
        report = log
    with publish.TREE_LOCK:
        _promote(args, report)


def _only_changes(log):
    def report(line):
        if "now enforces" in line or "is now held" in line:
            log(line)
    return report


def _beyond(counts, aside):
    """The sum of the counts, less what was set aside. Both are process ->
    count; a process that restarted is another process."""
    return sum(max(0, count - aside.get(process, 0)) for process, count in counts.items())


def _of(report, upatch, name):
    """process -> how many ``name`` it counted while it observed this payload."""
    key = (upatch.payload_sha256, "observe")
    counts = report["counts"].get(key, {})
    if name == "calls":
        # Past calls already recorded while a process was online are retained.
        # An abandoned inventory cannot start or complete an observation.
        return {p: row[name] for p, row in counts.items() if row["age"] < reports.ONLINE_WITHIN}
    if name == "faults":
        # A breaker removes the guard from loaded[] before the next report.
        # Preserve its final fault count as evidence for a durable hold.
        counts = {**counts, **report["tripped"].get(key, {})}
    return {process: count[name] for process, count in counts.items()}


BY = ("both", "calls", "time")


def _ready(args, seconds, calls):
    return ((args.promote_by == "calls" or seconds >= args.promote_after)
            and (args.promote_by == "time" or calls >= args.promote_calls))


def _progress(args, seconds, calls):
    """How far it is, in words."""
    of_time = "" if args.promote_by == "calls" else f" of {args.promote_after}s"
    of_calls = "" if args.promote_by == "time" else f" of {args.promote_calls}"
    return f"{seconds}s{of_time} and {calls}{of_calls} real calls observed"


def calls_seen(entry):
    """How many real calls an entry of ``OBSERVED`` stands for."""
    return _beyond(entry.get("calls", {}), entry.get("calls_aside", {}))


def resume(args, upatch):
    """Set aside what was reported so far and observe from the start. False
    if it is not held. The caller holds ``publish.TREE_LOCK``."""
    path = os.path.join(args.work, HELD)
    held = holds(args.work)
    entry = held.get(upatch.id)
    if not entry or entry["payload_sha256"] != upatch.payload_sha256 or not entry["held"]:
        return False
    report = reports.upatches(args.inventory).get(upatch.id) or reports.nothing()
    # The clock goes first: were this cut short, the upatch would still be held.
    observed = json_files.load(os.path.join(args.work, OBSERVED))
    observed[upatch.id] = {"payload_sha256": upatch.payload_sha256, "since": time.time(),
                           "calls": {}, "calls_aside": _of(report, upatch, "calls")}
    json_files.save(os.path.join(args.work, OBSERVED), observed)
    held[upatch.id] = {"payload_sha256": upatch.payload_sha256, "held": None}
    for name in ("hits", "faults"):
        held[upatch.id][name + "_aside"] = {**entry.get(name + "_aside", {}),
                                            **_of(report, upatch, name)}
    json_files.save(path, held)
    return True


def holds(work):
    """``HELD`` as it is kept now; the first builds that held a upatch counted
    only refusals, as ``calls``."""
    held = json_files.load(os.path.join(work, HELD))
    for entry in held.values():
        if entry["held"] and "calls" in entry["held"]:
            entry["held"] = {"since": entry["held"]["since"], "hits": entry["held"]["calls"],
                             "faults": 0}
        if "set_aside" in entry:
            entry["hits_aside"] = entry.pop("set_aside")
    return held


def why_held(hold):
    """The reason in words, from the ``held`` part of an entry of ``HELD``."""
    reasons = []
    if hold["hits"]:
        reasons.append(f"it would have refused {hold['hits']} call(s)")
    if hold["faults"]:
        reasons.append(f"it failed by itself on {hold['faults']} call(s)")
    return " and ".join(reasons)


def _hold(before, report, upatch):
    """The entry of ``HELD`` for this upatch now, and whether the hold is new."""
    if not before or before["payload_sha256"] != upatch.payload_sha256:
        before = {"payload_sha256": upatch.payload_sha256, "held": None}
    hits, faults = (_beyond(_of(report, upatch, name), before.get(name + "_aside", {}))
                    for name in ("hits", "faults"))
    was = before["held"]
    if not hits and not faults:
        return before, False
    # The most ever seen: the count drops when a process goes away.
    held = {"since": was["since"] if was else time.time(),
            "hits": max(hits, was["hits"] if was else 0),
            "faults": max(faults, was["faults"] if was else 0)}
    return dict(before, held=held), not was


def _promote(args, log):
    observed_before = json_files.load(os.path.join(args.work, OBSERVED))
    observed = {}       # only what is observed now: anything else starts over
    held_before = holds(args.work)
    held = {}           # kept for as long as this payload is in observe mode
    told = reports.upatches(args.inventory)
    tree = publish.load_tree(args.tree, None)
    promoted = []
    for upatch in list(tree.desired().values()):
        if upatch.mode != "observe":
            continue
        report = told.get(upatch.id) or reports.nothing()
        active_calls = _of(report, upatch, "calls")
        runs_it = bool(active_calls)
        waits_for_module = (upatch.payload_sha256, "pending") in report["refused"]
        refusals = sorted(category for digest, category in report["refused"]
                          if digest == upatch.payload_sha256 and category != "pending")

        if runs_it:
            seen = observed_before.get(upatch.id)
            if not seen or seen["payload_sha256"] != upatch.payload_sha256:
                seen = {"payload_sha256": upatch.payload_sha256, "since": time.time()}
            # Kept per process, so that the calls of one that is gone still count.
            calls = dict(seen.get("calls", {}))
            for process, count in active_calls.items():
                calls[process] = max(count, calls.get(process, 0))
            observed[upatch.id] = seen = dict(seen, calls=calls)
            observed_for = int(time.time() - seen["since"])
            called = calls_seen(seen)

        entry, newly_held = _hold(held_before.get(upatch.id), report, upatch)
        if entry["held"] or "hits_aside" in entry:
            held[upatch.id] = entry

        # The only replica can trip, leaving no active process to report.
        broken = "breaker_tripped" in refusals
        if broken:
            notices.add(args, "broken", f"{upatch.id} was taken out of a process while it was "
                        f"observed on {upatch.target}: it kept failing by itself. Review it "
                        "before enforcing.", upatch, once=f"broken|{upatch.id}|{upatch.payload_sha256}")
        if entry["held"]:
            log(f"promote: {upatch.id} {'is now' if newly_held else 'stays'} held in observe mode: "
                f"{why_held(entry['held'])}. Look at those calls, then enforce, resume or "
                "withdraw it")
            if newly_held and not broken:
                notices.add(args, "held", f"{upatch.id} no longer enforces by itself: while it was "
                            f"observed on {upatch.target}, {why_held(entry['held'])}. If those were "
                            "attacks, enforce it: until then nothing is refused. If they were "
                            "ordinary use, withdraw it.", upatch,
                            hits=entry["held"]["hits"], faults=entry["held"]["faults"])
        elif not runs_it:
            log(f"promote: {upatch.id} waits: "
                + ("its module is not imported anywhere yet" if waits_for_module
                   else "no process reports it loaded in observe mode"))
        elif refusals:
            log(f"promote: {upatch.id} stays in observe mode: a process reports "
                f"{', '.join(refusals)}")
        elif not _ready(args, observed_for, called):
            log(f"promote: {upatch.id} waits: {_progress(args, observed_for, called)}, none refused")
        else:
            publish.enforce(tree, upatch)
            promoted.append(upatch.id)
            log(f"promote: {upatch.id} now enforces after {observed_for}s and {called} real "
                "calls in observe mode")
            if not called:
                notices.add(args, "untested", f"{upatch.id} now enforces on {upatch.target} because "
                            "its time was up. The function was never called while it was observed, so "
                            "nothing is known about ordinary calls. Watch the first ones.", upatch)
    if observed != observed_before:
        json_files.save(os.path.join(args.work, OBSERVED), observed)
    if held != held_before:
        json_files.save(os.path.join(args.work, HELD), held)
    if promoted:
        publish.publish(args.tree, tree, args.key)
