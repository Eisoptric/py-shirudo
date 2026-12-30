"""Structured events: one JSON object per line on the ``depend-shirudo`` logger.

Every load and unload is logged with the upatch id and payload digest. A
code swap inside a running process is exactly what a security team wants
to see, so it is made loud, not quiet.
"""

import json
import logging
import os
import sys
import time

_logger = logging.getLogger("depend-shirudo")


def _ensure_handler():
    if not _logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(message)s"))
        _logger.addHandler(handler)
        _logger.setLevel(logging.INFO)
        _logger.propagate = False


_origin = {}


def identify(**fields):
    """Fields added to every line from now on (service, version, instance)."""
    _origin.update({k: v for k, v in fields.items() if v})


def emit(event, **fields):
    try:
        _ensure_handler()
        record = {"ts": round(time.time(), 3), "pid": os.getpid(), "event": event}
        record.update(_origin)
        record.update(fields)
        _logger.info(json.dumps(record, default=str, sort_keys=False))
    except Exception:
        pass
