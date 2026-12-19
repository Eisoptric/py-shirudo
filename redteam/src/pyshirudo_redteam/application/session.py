"""A red-team session: what a person can start, one thing at a time.

There is one job: attack from outside, in the boxes asked for. The board
starts it on a key press and keeps drawing while it runs. Before the first
job the session reads the dependency lock, asks the advisory database, and
starts ordinary traffic against the running service.
"""

import collections
import threading

from .report import write_report

OUTSIDE = "outside"
JOB_NAMES = {OUTSIDE: "attacking from outside"}


class Session:
    def __init__(self, board, out, adapters):
        self.board = board
        self.out = out                 # where the report goes
        self.adapters = adapters
        self.busy_with = None          # the job running now, or None
        self._prepared = False
        self._model = None
        self._thread = None
        self._lock = threading.Lock()

    # -- starting and stopping ---------------------------------------------------

    def start(self, job, boxes=None):
        """Start a job in the background. Returns False if one is running."""
        with self._lock:
            if self.busy_with is not None:
                self.board.log(f"busy {JOB_NAMES[self.busy_with]}; wait for it to finish")
                return False
            self.busy_with = job
            self.board.stop_requested = False
        self._thread = threading.Thread(target=self._run, args=(job, boxes), daemon=True)
        self._thread.start()
        return True

    def ask_to_stop(self):
        """Stop the running job gently: no new attack starts, those under way
        finish, and what was done is kept and reported."""
        if self.busy_with is None or self.board.stop_requested:
            return False
        self.board.stop_requested = True
        self.board.log("stopping: no new attack starts; those under way finish first")
        return True

    def finish(self):
        """Before leaving in the middle of a job: stop it gently and wait, so
        that what was done is on the board and in the report. Returns True if
        there was a job to wait for."""
        if self.busy_with is None:
            return False
        self.ask_to_stop()
        self.wait()
        return True

    def stop(self):
        if self.board.traffic is not None:
            self.board.traffic.stop.set()

    def wait(self):
        if self._thread is not None:
            self._thread.join()

    def _run(self, job, boxes):
        try:
            self.prepare()
            self._attack_from_outside(boxes)
        except Exception as error:
            self.board.log(f"{JOB_NAMES[job]} failed: {type(error).__name__}: {error}")
        finally:
            self.board.stop_requested = False
            self.board.nothing_in_hand()
            self.board.phase = "idle"
            with self._lock:
                self.busy_with = None

    # -- the work -----------------------------------------------------------------

    def prepare(self):
        """Done once, before the first job."""
        if self._prepared:
            return
        board, adapters = self.board, self.adapters
        board.phase = "reading the dependency lock"
        packages = adapters.read_lock()
        board.package_count = len(packages)
        board.log(f"dependency chain: {len(packages)} locked packages")

        board.phase = "asking the advisory database"
        self.advisories = adapters.find_advisories(packages)
        board.advisory_count = len(self.advisories)
        board.log(_advisory_summary(self.advisories))

        if adapters.start_traffic is not None and adapters.traffic_script is not None:
            board.traffic = adapters.start_traffic(adapters.traffic_script, board.log)
            board.log("ordinary traffic to the running service is going in the background")
        self._prepared = True

    def model(self):
        if self._model is None:
            self._model = self.adapters.make_model()
            self.board.model = self._model
        return self._model

    def _attack_from_outside(self, boxes):
        board = self.board
        board.phase = "attacking from outside, over HTTP"
        results = self.adapters.attack_from_outside(self.model(), board, self.advisories, boxes)
        if not board.stop_requested:
            board.replace_boxes(results)       # a stopped run was put on the board box by box
        board.log(f"report  {write_report(board, self.out)}")


def _advisory_summary(advisories):
    per_package = collections.Counter(advisory.package for advisory in advisories)
    parts = [f"{count} {package}" for package, count in per_package.most_common()]
    return f"advisories for those versions: {len(advisories)} ({', '.join(parts)})"
