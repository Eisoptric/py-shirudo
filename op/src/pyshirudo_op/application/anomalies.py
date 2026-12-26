"""What happens to a upatch after it enforces.

**Refusals never change anything here.** An attack that is stopped and an
ordinary request that is wrongly refused count the same, so whoever attacks
could raise the count at will. Were a rise to withdraw the upatch, attacking
harder would switch the protection off. Refusals make a notice, and a person
looks: at the first one, and at every tenfold after it.
"""

from pyshirudo_op.application import notices, publish
from pyshirudo_op.infrastructure import reports


def check(args, log):
    """Look at every upatch that enforces. The operator service calls this often."""
    with publish.TREE_LOCK:
        tree = publish.load_tree(args.tree, None)
        told = reports.upatches(args.inventory)
        for upatch in list(tree.desired().values()):
            if upatch.mode == "enforce":
                _tell_refusals(args, log, upatch, told.get(upatch.id) or reports.nothing())


def _tell_refusals(args, log, upatch, report):
    counts = report["counts"].get((upatch.payload_sha256, "enforce"), {})
    refused = sum(count["hits"] for count in counts.values())
    calls = sum(count["calls"] for count in counts.values())
    if not refused:
        return
    level = len(str(refused))         # 1, 10, 100, ...
    text = (f"{upatch.id} refused {refused} of {calls} call(s) of {upatch.target}. An attack and an "
            "ordinary request that is wrongly refused look the same from here: look at them, and "
            "withdraw the upatch if they were ordinary use.")
    if notices.add(args, "refusing", text, upatch, hits=refused, calls=calls,
                   once=f"refusing|{upatch.id}|{upatch.payload_sha256}|{level}"):
        log(f"notice: {text}")
