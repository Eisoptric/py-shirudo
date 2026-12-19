"""Everything a session knows so far. The use cases write to the board; the
display and the report read it."""

import collections
import threading
import time
from dataclasses import fields

from ..domain import external


class Board:
    def __init__(self):
        self.lock = threading.RLock()
        self.started = time.time()
        self.phase = "starting"
        self.package_count = 0
        self.advisory_count = 0
        self.surface = None             # what the service shows from outside
        self.results = []               # [ExternalResult], every box together
        self.working = {}               # (box, advisory id) -> where that attack is now
        self.progress = {}              # box -> {"total", "done", "started"} while it runs
        self.hidden = {}                # box -> its earlier results, out of sight while it runs
        self.stop_requested = False     # the person asked the running job to stop
        self.model = None               # the model of this session, for its usage
        self.showing_last_run = False   # the results on show are from an earlier session
        self.traffic = None             # BackgroundTraffic against the running service
        self.events = collections.deque(maxlen=300)
        self.listeners = []             # called with each event's text

    # -- written by the use cases -----------------------------------------------

    def log(self, message):
        text = str(message)
        with self.lock:
            self.events.append((time.time(), text))
        for listener in self.listeners:
            listener(text)

    def at(self, box, advisory_id, package, stage):
        """An attack reached a stage. Called by the use case as it goes."""
        with self.lock:
            self.working[(box, advisory_id)] = {
                "box": box, "advisory_id": advisory_id, "package": package, "stage": stage,
                "since": time.time()}

    def begin_box(self, box, total):
        """A box starts. Its earlier results leave the screen, so that what is
        shown is this run only; they come back for what a stopped run did not
        reach."""
        with self.lock:
            self.hidden[box] = [result for result in self.results if result.box == box]
            self.results = [result for result in self.results if result.box != box]
            self.progress[box] = {"total": total, "done": 0, "started": time.time()}
            self.showing_last_run = False

    def end_box(self, box, results, stopped=False):
        """A box is over. Stopped part-way, what it did replaces only those
        advisories; otherwise its results are the box's whole account."""
        with self.lock:
            done = {result.advisory_id for result in results}
            kept = [result for result in self.hidden.pop(box, []) if result.advisory_id not in done] \
                if stopped else []
            self.results = [result for result in self.results if result.box != box] + kept + list(results)
            self.progress.pop(box, None)

    def stopping(self):
        return self.stop_requested

    def put(self, result):
        """An attack is over: its result is on show at once, in place of
        whatever was known of that advisory in that box."""
        with self.lock:
            if result.box in self.progress:
                self.progress[result.box]["done"] += 1
            self.working.pop((result.box, result.advisory_id), None)
            self.results = [known for known in self.results
                            if (known.box, known.advisory_id) != (result.box, result.advisory_id)]
            self.results.append(result)

    def nothing_in_hand(self):
        with self.lock:
            self.working.clear()
            self.progress.clear()
            for box, earlier in self.hidden.items():      # a job that failed part-way
                shown = {result.advisory_id for result in self.results if result.box == box}
                self.results += [result for result in earlier if result.advisory_id not in shown]
            self.hidden.clear()

    def replace_boxes(self, new_results):
        """Take the results of a run: they replace what was known of the
        boxes that ran, and leave the other boxes as they were."""
        ran = {result.box for result in new_results}
        with self.lock:
            kept = [result for result in self.results if result.box not in ran]
            self.results = kept + list(new_results)
            self.showing_last_run = False

    def restore(self, report):
        """Show what the last session found, until a new run replaces it."""
        with self.lock:
            self.showing_last_run = True
            self.package_count = report.get("packages", 0)
            self.advisory_count = report.get("advisories", 0)
            self.results = []
            for box in external.BOXES:
                for saved in (report.get("boxes") or {}).get(box, {}).get("results", []):
                    result = _from_saved(external.ExternalResult, saved)
                    result.box = box
                    self.results.append(result)
        if report.get("at"):
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(report["at"]))
            self.log(f"showing what the last run found ({when}); a new run replaces it")

    def clear(self):
        with self.lock:
            self.results = []
            self.working = {}
            self.progress = {}
            self.hidden = {}
            self.surface = None
            self.showing_last_run = False

    # -- read by the display and the report -------------------------------------

    def in_hand(self):
        """The attacks under way, those being worked on first, then by how
        long they have been where they are."""
        with self.lock:
            rows = list(self.working.values())
        return sorted(rows, key=lambda row: (row["stage"] in external.WAITING,
                                             external.BOXES.index(row["box"]), row["since"]))

    def in_box(self, box):
        with self.lock:
            return [result for result in self.results if result.box == box]

    def account(self, box):
        results = self.in_box(box)
        if not results:
            return None
        return external.account(results)


def _from_saved(kind, saved):
    """A dataclass from a saved dictionary, ignoring fields it no longer has."""
    known = {field.name for field in fields(kind)}
    values = {name: value for name, value in saved.items() if name in known}
    for field in fields(kind):
        values.setdefault(field.name, "" if field.type is str else None)
    values["blocked_by"] = values.get("blocked_by") or []
    values["traffic"] = values.get("traffic") or {}
    values["attempts"] = values.get("attempts") or 0
    values["chain"] = values.get("chain") or []
    values["gained"] = values.get("gained") or ""
    return kind(**values)
