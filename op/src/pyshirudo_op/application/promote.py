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
  tripped.

How often it would have refused a call is logged, not judged: from here an
attack and a false positive look the same.
"""

import os
import time

from pyshirudo_op.application import publish
from pyshirudo_op.infrastructure import json_files, reports

OBSERVED = "observed.json"      # upatch id -> the payload, and since when a process has it


def promote_soaked(args, log, quiet=False):
    """Make the observe-mode upatches that are ready enforce. With ``quiet``
    only promotions are reported: the operator service calls this often."""
    if args.promote_after is None or not args.tree:
        return
    if quiet:
        report = _only_promotions(log)
    else:
        report = log
    with publish.TREE_LOCK:
        _promote(args, report)


def _only_promotions(log):
    def report(line):
        if "now enforces" in line:
            log(line)
    return report


def _promote(args, log):
    before = json_files.load(os.path.join(args.work, OBSERVED))
    observed = {}       # only what is observed now: anything else starts over
    told = reports.upatches(args.inventory)
    tree = publish.load_tree(args.tree, None)
    promoted = []
    for upatch in list(tree.desired().values()):
        if upatch.mode != "observe":
            continue
        report = told.get(upatch.id, {"modes": set(), "hits": 0, "refused": set()})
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

        if not runs_it and not holds_it:
            log(f"promote: {upatch.id} waits: no process reports it loaded in observe mode")
        elif refusals:
            log(f"promote: {upatch.id} stays in observe mode: a process reports "
                f"{', '.join(refusals)}")
        elif observed_for < args.promote_after:
            log(f"promote: {upatch.id} waits: {observed_for}s of {args.promote_after}s "
                f"observed, would have refused {report['hits']} call(s)")
        else:
            publish.enforce(tree, upatch)
            promoted.append(upatch.id)
            log(f"promote: {upatch.id} now enforces after {observed_for}s in observe mode "
                f"(would have refused {report['hits']} call(s))")
    if observed != before:
        json_files.save(os.path.join(args.work, OBSERVED), observed)
    if promoted:
        publish.publish(args.tree, tree, args.key)
