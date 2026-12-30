"""Tell an operator what this process runs.

A report is one JSON document: who the process is (service, version,
instance), its inventory (packages, imported modules), which upatches are
loaded and how often each refused a call, and, only when
``DEPEND_SHIRUDO_SEND_SOURCE`` is set, the application's own source (see
``appsource``). Two ways to send it:

``Reporter``     POSTs it to ``<operator>/v1/reports``, with the engine's
                 recent events.
``LogReporter``  writes it to the process's log, where the platform's log
                 collection picks it up (CloudWatch, Cloud Logging, `docker
                 logs`). The process then needs no route to the operator at
                 all. Events are log lines already.

Either way a report goes out when something changed, and a sign of life at
least every ``heartbeat`` seconds, so a quiet process can be told from a
dead one. Nothing that comes back is acted on: a process takes instructions
only from a signed tree.
"""

import collections
import json
import os
import sys
import threading
import time

from depend_shirudo_spec import transport
from depend_shirudo.infrastructure import appsource, identity, inventory, telemetry

CHUNK = 6000   # characters of JSON per log line: well under what log drivers split at


def document(status, started, source=None):
    upatches = None
    if status is not None:
        state = status()
        upatches = {"generation": state["generation"], "loaded": state["loaded"],
                    "not_loaded": state["not_loaded"]}
    doc = inventory.snapshot()
    doc.update(identity.fields())
    doc.update(pid=os.getpid(), started=started, upatches=upatches)
    if source is not None:
        # Only with DEPEND_SHIRUDO_SEND_SOURCE: the application's own source, or its digest.
        doc["source"] = source.for_report()
    return doc


class _Base:
    def __init__(self, status=None, heartbeat=20):
        self.status = status
        self.heartbeat = heartbeat
        self.started = time.time()
        self._mark = None
        self._sent_at = 0.0
        self.source = appsource.Sender()

    def _changed(self):
        upatches = self.status() if self.status is not None else None
        if upatches:
            # Every call changes the count. Worth a report of its own is each doubling;
            # the exact number goes out with the next one.
            upatches = dict(upatches, loaded=[dict(u, calls=u["calls"].bit_length())
                                              for u in upatches["loaded"]])
        return (len(sys.modules), json.dumps(upatches, sort_keys=True, default=str))


class Reporter(_Base):
    def __init__(self, base_url, token=None, status=None, heartbeat=20, timeout=5, *, desktop_tls=None):
        super().__init__(status, heartbeat)
        self.url = transport.endpoint(base_url) + "/v1/reports"
        self.desktop_tls = desktop_tls
        self.token = token
        self.timeout = timeout
        self.events = collections.deque(maxlen=200)
        self._seq = 0
        self._lock = threading.Lock()

    def note(self, event, fields):
        """Remember one engine event. Called from application threads; never raises."""
        try:
            with self._lock:
                self._seq += 1
                self.events.append(dict(fields, seq=self._seq, ts=round(time.time(), 3),
                                        event=event))
        except Exception:
            pass

    def write(self):
        mark = (self._changed(), self._seq)
        now = time.time()
        if mark == self._mark and now - self._sent_at < self.heartbeat:
            return False
        doc = document(self.status, self.started, self.source)
        with self._lock:
            doc["events"] = list(self.events)
        self._post(doc)
        self.source.delivered()
        self._mark, self._sent_at = mark, now
        return True

    def _post(self, doc):
        import urllib.request

        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        request = urllib.request.Request(self.url, data=json.dumps(doc, default=str).encode(),
                                         headers=headers, method="POST")
        with transport.send(request, timeout=self.timeout, desktop_tls=self.desktop_tls) as r:
            r.read(1024)


class LogReporter(_Base):
    """The report as log lines. A full report is written in numbered parts
    (``event: report``) only when it changed; in between, one short
    ``heartbeat`` line per ``heartbeat`` seconds."""

    def __init__(self, status=None, heartbeat=60, emit=telemetry.emit):
        super().__init__(status, heartbeat)
        self.emit = emit
        self._number = 0

    def write(self):
        mark = self._changed()
        now = time.time()
        if mark != self._mark:
            self._number += 1
            text = json.dumps(document(self.status, self.started), default=str,
                              separators=(",", ":"))
            parts = [text[i:i + CHUNK] for i in range(0, len(text), CHUNK)]
            for n, part in enumerate(parts, 1):
                self.emit("report", format="inventory-v1", report=self._number,
                          part=n, parts=len(parts), data=part,
                          started=self.started)
            self._mark, self._sent_at = mark, now
            return True
        if now - self._sent_at >= self.heartbeat:
            self.emit("heartbeat", started=self.started)
            self._sent_at = now
        return False
