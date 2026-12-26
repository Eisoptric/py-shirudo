"""From observing to enforcing, without a person.

A upatch is promoted when all of this holds:

- processes have been seen to run or hold it for ``promote_after`` seconds (15
  minutes unless the operator was told otherwise; ``None`` leaves every
  promotion to a person). The clock starts with the first report of exactly
  that payload, not when it was staged, and starts again when every process
  that had it is gone;
- at least one reporting process runs exactly that payload in observe mode,
  or holds it for a module that is not imported yet;
- no process reports that it could not load it, or that its circuit breaker
  tripped;
- it would not have refused a single call while it was observed.

From here an attack and a false positive look the same, so one call it would
have refused is enough to hold it: it stays in observe mode, and the hold is
written down, because the count is gone when the process is. A person then
enforces it, withdraws it, or resumes: the calls reported so far are set
aside and the observation period starts again. One more holds it again.
"""

import os
import time

from pyshirudo_op.application import publish
from pyshirudo_op.infrastructure import json_files, reports

OBSERVED = "observed.json"      # upatch id -> the payload, and since when a process has it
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


def _not_set_aside(calls, entry):
    """How many of the reported calls no person has set aside. ``calls`` is
    process -> count; a process that restarted is another process."""
    set_aside = entry.get("set_aside", {})
    return sum(max(0, count - set_aside.get(process, 0)) for process, count in calls.items())


def resume(args, upatch_id, payload_sha256):
    """Set aside the calls reported so far and observe from the start. False
    if this payload is not held. The caller holds ``publish.TREE_LOCK``."""
    path = os.path.join(args.work, HELD)
    held = json_files.load(path)
    entry = held.get(upatch_id)
    if not entry or entry["payload_sha256"] != payload_sha256 or not entry["held"]:
        return False
    told = reports.upatches(args.inventory).get(upatch_id, {"calls": {}})
    calls = {process: count for (digest, process), count in told["calls"].items()
             if digest == payload_sha256}
    # The clock goes first: were this cut short, the upatch would still be held.
    observed = json_files.load(os.path.join(args.work, OBSERVED))
    observed.pop(upatch_id, None)
    json_files.save(os.path.join(args.work, OBSERVED), observed)
    held[upatch_id] = {"payload_sha256": payload_sha256, "held": None,
                       "set_aside": {**entry.get("set_aside", {}), **calls}}
    json_files.save(path, held)
    return True


def _promote(args, log):
    before = json_files.load(os.path.join(args.work, OBSERVED))
    observed = {}       # only what is observed now: anything else starts over
    held_before = json_files.load(os.path.join(args.work, HELD))
    held = {}           # kept for as long as this payload is in observe mode
    told = reports.upatches(args.inventory)
    tree = publish.load_tree(args.tree, None)
    promoted = []
    for upatch in list(tree.desired().values()):
        if upatch.mode != "observe":
            continue
        report = told.get(upatch.id, {"modes": set(), "hits": 0, "refused": set(), "calls": {}})
        runs_it = (upatch.payload_sha256, "observe") in report["modes"]
        # A process that holds it until its module is imported has accepted it:
        # there is nothing to observe before then, and it must refuse from the
        # first call after.
        holds_it = (upatch.payload_sha256, "pending") in report["refused"]
        refusals = sorted(category for digest, category in report["refused"]
                          if digest == upatch.payload_sha256 and category != "pending")

        if runs_it or holds_it:
            seen = before.get(upatch.id)
            if not seen or seen["payload_sha256"] != upatch.payload_sha256:
                seen = {"payload_sha256": upatch.payload_sha256, "since": time.time()}
            observed[upatch.id] = seen
            observed_for = int(time.time() - seen["since"])

        hold = held_before.get(upatch.id)
        if not hold or hold["payload_sha256"] != upatch.payload_sha256:
            hold = {"payload_sha256": upatch.payload_sha256, "held": None, "set_aside": {}}
        calls = _not_set_aside({process: count for (digest, process), count
                                in report["calls"].items()
                                if digest == upatch.payload_sha256}, hold)
        newly_held = calls and not hold["held"]
        if calls:
            # The most ever seen: the count drops when a process goes away.
            most = max(calls, (hold["held"] or {}).get("calls", 0))
            since = (hold["held"] or {}).get("since") or time.time()
            hold = dict(hold, held={"since": since, "calls": most})
        if hold["held"] or hold["set_aside"]:
            held[upatch.id] = hold

        if hold["held"]:
            log(f"promote: {upatch.id} {'is now' if newly_held else 'stays'} held in observe mode: "
                f"it would have refused {hold['held']['calls']} call(s). Check whether they were "
                "attacks, then enforce, resume or withdraw it")
        elif not runs_it and not holds_it:
            log(f"promote: {upatch.id} waits: no process reports it loaded in observe mode")
        elif refusals:
            log(f"promote: {upatch.id} stays in observe mode: a process reports "
                f"{', '.join(refusals)}")
        elif observed_for < args.promote_after:
            log(f"promote: {upatch.id} waits: {observed_for}s of {args.promote_after}s "
                "observed, would have refused no call")
        else:
            publish.enforce(tree, upatch)
            promoted.append(upatch.id)
            log(f"promote: {upatch.id} now enforces after {observed_for}s in observe mode")
    if observed != before:
        json_files.save(os.path.join(args.work, OBSERVED), observed)
    if held != held_before:
        json_files.save(os.path.join(args.work, HELD), held)
    if promoted:
        publish.publish(args.tree, tree, args.key)
