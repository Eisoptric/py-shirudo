"""Reports that arrive as log lines.

Use a dedicated stream. The collector and the receiver apply the same
event and field allowlists. Pre-preview chunks could include command-line
arguments and source. Reject them before sending any bytes.
"""

import json
import time


class LogIngest:
    def __init__(self, operator):
        self.operator = operator
        self.parts = {}    # (instance, started, report number) -> {part: text}
        self.taken = 0

    def feed(self, line):
        """Take one line of a target's log. True if it was one of ours."""
        record = _record(line)
        if record is None:
            return False
        self.taken += 1
        event = record["event"]
        if event == "report":
            self._part(record)
        elif event == "heartbeat":
            self.operator.touch(record["instance"])
        else:
            self.operator.take_event(record)
        return True

    def _part(self, record):
        try:
            key = (record["instance"], record.get("started"), int(record["report"]))
            number, total, data = int(record["part"]), int(record["parts"]), str(record["data"])
        except (KeyError, TypeError, ValueError):
            return
        if not 1 <= number <= total <= 400:
            return
        parts = self.parts.setdefault(key, {})
        parts[number] = data
        if len(parts) == total:
            del self.parts[key]
            try:
                doc = json.loads("".join(parts[n] for n in range(1, total + 1)))
                if isinstance(doc, dict) and not {"source", "argv", "events"}.intersection(doc):
                    self.operator.take_report(doc)
            except (TypeError, ValueError):
                pass   # not a report after all: a truncated or foreign line
        if len(self.parts) > 200:   # reports that never completed
            for stale in list(self.parts)[:100]:
                del self.parts[stale]


_EVENTS = {
    "report", "heartbeat", "tree_accepted", "tree_refused", "keys_accepted", "keys_refused", "upatch_loaded",
    "upatch_unloaded", "upatch_pending", "upatch_refused", "upatch_blocked",
    "upatch_would_block", "upatch_fault", "engine_started", "engine_error", "report_failed",
}
_FIELDS = {
    "event", "instance", "host", "service", "version", "pid", "started", "ts",
    "id", "generation", "tree_id", "payload_sha256", "category", "mode", "target",
}


def _record(line):
    """Drop collector prefixes, application logs and unrelated event fields."""
    try:
        record = json.loads(line[line.index("{"):])
    except ValueError:
        return None
    if (not isinstance(record, dict) or not isinstance(record.get("instance"), str)
            or not isinstance(record.get("event"), str) or record["event"] not in _EVENTS):
        return None
    fields = _FIELDS
    if record["event"] == "report":
        # Only our current log reporter emits inventory-v1. Older formats
        # may have serialized sensitive material into the chunk itself.
        if (record.get("format") != "inventory-v1"
                or not isinstance(record.get("data"), str) or len(record["data"]) > 6000
                or not isinstance(record.get("started"), (int, float))
                or not all(type(record.get(k)) is int for k in ("report", "part", "parts"))
                or not 1 <= record["part"] <= record["parts"] <= 400):
            return None
        fields = fields | {"format", "report", "part", "parts", "data"}
    return {k: v for k, v in record.items() if k in fields and isinstance(v, (str, int, float))}


def filtered(line):
    record = _record(line)
    if record is not None:
        return json.dumps(record, separators=(",", ":"))
    return None


def forward(lines, url, token, batch=200, wait=1.0, post=None):
    """Forward only depend-shirudo events from a dedicated target log stream."""
    import urllib.request
    from depend_shirudo_spec import transport

    url = transport.endpoint(url)

    def send(chunk):
        request = urllib.request.Request(
            url.rstrip("/") + "/v1/logs", data="\n".join(chunk).encode("utf-8", "replace"),
            headers={"Authorization": "Bearer " + token, "Content-Type": "text/plain"},
            method="POST")
        with transport.send(request, timeout=15) as response:
            response.read(1024)

    post = post or send
    sent, chunk, last = 0, [], time.time()
    for line in lines:
        line = filtered(line)
        if line is not None:
            chunk.append(line)
        if len(chunk) >= batch or (chunk and time.time() - last >= wait):
            post(chunk)
            sent, chunk, last = sent + len(chunk), [], time.time()
    if chunk:
        post(chunk)
        sent += len(chunk)
    return sent
