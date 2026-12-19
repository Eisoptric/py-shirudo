"""Ordinary traffic for the service under test.

What "ordinary" means depends on the service, so it comes from a script the
service's owner writes (for the demo shop: demo/shop/smoke.py). The script
defines:

    BASE                          the service's address; set before a call
    business() -> (steps, token, customer)
                                  one round of ordinary use; ``steps`` is a
                                  list of (name, worked) pairs
    attacks(token, customer) -> [(name, succeeded, status)]     (optional)
                                  attacks the script knows, over HTTP
"""

import collections
import importlib.util
import threading
import time


def load_script(path, base_url):
    spec = importlib.util.spec_from_file_location("redteam_traffic_script", path)
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    script.BASE = base_url
    return script


class BackgroundTraffic(threading.Thread):
    """Rounds of ordinary use, one after another, until stopped. A step that
    fails is a false kill or an outage, whatever its cause."""

    def __init__(self, script, on_failure=None):
        super().__init__(daemon=True)
        self.script = script
        self.on_failure = on_failure
        self.stop = threading.Event()
        self.rounds = 0
        self.lost_rounds = 0
        self.steps = 0
        self.failed = collections.Counter()      # step name -> how often it failed
        self._finished_at = collections.deque(maxlen=4000)

    def run(self):
        while not self.stop.is_set():
            try:
                steps, _, _ = self.script.business()
            except Exception as error:
                self.lost_rounds += 1
                self._report(f"a round of ordinary traffic was lost: {type(error).__name__}")
                time.sleep(1)
                continue
            self.rounds += 1
            now = time.time()
            for name, worked in steps:
                self.steps += 1
                self._finished_at.append(now)
                if not worked:
                    self.failed[name] += 1
                    self._report(f"ordinary request failed: {name}")
            time.sleep(0.2)

    def _report(self, message):
        if self.on_failure:
            self.on_failure(message)

    def failures(self):
        return sum(self.failed.values())

    def per_second(self, window=10):
        since = time.time() - window
        recent = sum(1 for moment in self._finished_at if moment >= since)
        return recent / window
