"""What happens to a upatch after it enforces.

**Refusals never change anything here.** An attack that is stopped and an
ordinary request that is wrongly refused count the same, so whoever attacks
could raise the count at will. Were a rise to withdraw the upatch, attacking
harder would switch the protection off. Refusals make a notice, and a person
looks: at the first one, and at every tenfold after it.

**A upatch that does not work is withdrawn, everywhere.** The sign of that is
not a refusal but a fault: its own code fails, which no refusal does. In each
process a circuit breaker takes it out at 3 faults within a minute that are
at least a tenth of the calls (``domain/breaker.py`` of the target). When
that has happened in half of the processes that report the upatch, it is
deleted from the tree, so that processes that start later do not load it
either. In fewer than half it stays, and a notice says so.

What cannot be told apart: an input that makes the upatch fail and comes from
an attacker, from one that comes from a customer. Somebody who knows such an
input and sends it as a tenth or more of all calls, to half of the processes,
gets the upatch withdrawn. Fewer than that fail their own requests only.
"""

import os

from depend_shirudo_op.application import notices, publish
from depend_shirudo_op.infrastructure import json_files, reports

BEFORE = "tripped_before.json"   # upatch id -> payload, and who had tripped when a person enforced it
ALIVE = 90                       # seconds since its last report that a process counts as running


def enforced(args, upatch):
    """A person makes it enforce. A process whose breaker took it out while it
    observed never loads it again and goes on saying so: that is not news."""
    report = reports.upatches(args.inventory).get(upatch.id) or reports.nothing()
    before = json_files.load(os.path.join(args.work, BEFORE))
    before[upatch.id] = {"payload_sha256": upatch.payload_sha256,
                         "processes": sorted(_tripped(report, upatch))}
    json_files.save(os.path.join(args.work, BEFORE), before)


def _tripped(report, upatch):
    """process -> counts, over both modes."""
    return {**report["tripped"].get((upatch.payload_sha256, "observe"), {}),
            **report["tripped"].get((upatch.payload_sha256, "enforce"), {})}


def check(args, log):
    """Look at every upatch that enforces. The operator service calls this often."""
    with publish.TREE_LOCK:
        tree = publish.load_tree(args.tree, None)
        told = reports.upatches(args.inventory)
        before = json_files.load(os.path.join(args.work, BEFORE))
        for upatch in list(tree.desired().values()):
            if upatch.mode != "enforce":
                continue
            report = told.get(upatch.id) or reports.nothing()
            known = before.get(upatch.id, {})
            old = known.get("processes", []) if known.get("payload_sha256") == upatch.payload_sha256 else []
            if not _withdraw_if_broken(args, log, upatch, report, old):
                _tell(args, log, upatch, report)


def _withdraw_if_broken(args, log, upatch, report, old):
    broken = {process: counts for process, counts in _tripped(report, upatch).items()
              if counts["age"] <= ALIVE and process not in old}
    if not broken:
        return False
    running = [process for process, counts
               in report["counts"].get((upatch.payload_sha256, "enforce"), {}).items()
               if counts["age"] <= ALIVE and process not in broken]
    calls, faults = (sum(counts[name] for counts in broken.values()) for name in ("calls", "faults"))
    facts = {"processes": len(broken), "of": len(broken) + len(running),
             "calls": calls, "faults": faults}
    what = (f"it failed by itself on {faults} of {calls} call(s) in {facts['processes']} of "
            f"{facts['of']} process(es)")
    if 2 * len(broken) < facts["of"]:
        if notices.add(args, "failing", f"{upatch.id} was taken out of some processes: {what}. The "
                       "others keep it. Withdraw it if that was ordinary use.", upatch,
                       once=f"failing|{upatch.id}|{upatch.payload_sha256}", **facts):
            log(f"anomaly: {upatch.id}: {what}; the others keep it")
        return False
    publish.withdraw(args.tree, upatch.id, key=args.key)
    notices.add(args, "withdrawn", f"{upatch.id} was withdrawn from every process: {what}. "
                f"{upatch.target} runs unguarded again, so upgrade the package or build a new "
                "upatch.", upatch, **facts)
    log(f"anomaly: {upatch.id} is withdrawn: {what}")
    return True


def _tell(args, log, upatch, report):
    counts = report["counts"].get((upatch.payload_sha256, "enforce"), {}).values()
    calls, refused, faults = (sum(count[name] for count in counts)
                              for name in ("calls", "hits", "faults"))
    for kind, number, text in (
            ("refusing", refused,
             f"{upatch.id} refused {refused} of {calls} call(s) of {upatch.target}. An attack and an "
             "ordinary request that is wrongly refused look the same from here: look at them, and "
             "withdraw the upatch if they were ordinary use."),
            ("faults", faults,
             f"{upatch.id} failed by itself on {faults} of {calls} call(s) of {upatch.target}. Those "
             "requests got an error. It is too small a part to withdraw it.")):
        # At 1, 10, 100, ...
        if number and notices.add(args, kind, text, upatch, hits=refused, calls=calls, faults=faults,
                                  once=f"{kind}|{upatch.id}|{upatch.payload_sha256}|{len(str(number))}"):
            log(f"notice: {text}")
