"""Where each advisory of a running pass is, for people to watch.

A pass writes here as it goes; the dashboard reads a snapshot. Nothing in
the pipeline reads it back: it decides nothing.
"""

import threading
import time

WAITING_FOR_TRIAGE = "waiting_for_triage"
TRIAGE = "triage"                    # a model reads the advisory and the fix
SOURCE_TRIAGE = "source_triage"      # can the application reach the function at all
WAITING_TO_BUILD = "waiting_to_build"
BUILDING = "building"                # both releases installed, an oracle written and checked
FORGING = "forging"                  # blue writes, red attacks, the exam

# The order of the pipeline, and the order of the list: furthest first.
ORDER = (FORGING, BUILDING, SOURCE_TRIAGE, TRIAGE, WAITING_TO_BUILD, WAITING_FOR_TRIAGE)
WAITING = (WAITING_FOR_TRIAGE, WAITING_TO_BUILD)


class Progress:
    def __init__(self):
        self.lock = threading.Lock()
        self.items = {}         # advisory id -> where it is

    def at(self, finding, stage, target=None):
        """A finding reached a stage. ``target`` is the function, once known."""
        advisory_id = finding["advisory"]["id"]
        now = time.time()
        with self.lock:
            item = self.items.get(advisory_id) or {
                "id": advisory_id, "package": finding["package"],
                "version": finding["version"], "target": None, "entered": now}
            item.update(stage=stage, since=now, doing="")
            if target:
                item["target"] = target
            if finding.get("members"):
                item["also"] = [member["advisory"]["id"] for member in finding["members"]
                                if member["advisory"]["id"] != advisory_id]
            self.items[advisory_id] = item

    def doing(self, finding, line):
        """What is being done about a finding right now, in a few words."""
        with self.lock:
            item = self.items.get(finding["advisory"]["id"])
            if item is not None:
                item["doing"] = line.strip()[:200]

    def done(self, finding):
        """A finding is settled: it leaves the list, with every advisory it stood for."""
        with self.lock:
            self.items.pop(finding["advisory"]["id"], None)
            for member in finding.get("members") or []:
                self.items.pop(member["advisory"]["id"], None)

    def clear(self):
        with self.lock:
            self.items.clear()

    def snapshot(self):
        """What is in hand, furthest along first, then longest in its stage."""
        with self.lock:
            items = [dict(item) for item in self.items.values()]
        return sorted(items, key=lambda item: (ORDER.index(item["stage"]), item["since"]))
