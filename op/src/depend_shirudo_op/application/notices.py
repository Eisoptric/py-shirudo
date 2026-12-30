"""What the people who run this should look at, kept and sent.

A notice is written down first (``NOTICES`` in the scan's directory, which is
what the dashboard shows) and sent afterwards, so that neither a restart nor
a webhook that is down loses one. It goes to one URL that a person entered in
the settings, as a POST with a JSON body, and to nowhere if there is none.

It names the upatch, the function and numbers. It never holds an input, a
reason text, or anything else a request could have put there.
"""

import os
import threading
import time

from depend_shirudo_op.infrastructure import json_files, webhook

NOTICES = "notices.json"
KEPT = 200
TRIES = 10          # with the waits below, for about three hours

LOCK = threading.Lock()


def load(work):
    return json_files.load(os.path.join(work, NOTICES), [])


def add(args, kind, text, upatch=None, once=None, **facts):
    """Write a notice down. With ``once``, only if there is none with that
    key yet. Returns True if it is new."""
    with LOCK:
        notices = load(args.work)
        if once and any(notice.get("once") == once for notice in notices):
            return False
        notices.append({
            "id": (notices[-1]["id"] + 1) if notices else 1, "at": time.time(), "kind": kind,
            "text": text, "upatch": upatch.id if upatch else None,
            "target": upatch.target if upatch else None,
            "fixes": list(upatch.fixes) if upatch else [], "facts": facts, "once": once,
            # One written while no webhook was set is not sent when one is set later.
            "send": bool(args.notify_url), "sent": None, "tries": 0, "next": 0, "error": None})
        json_files.save(os.path.join(args.work, NOTICES), notices[-KEPT:])
    if getattr(args, "notice_wake", None) is not None:
        args.notice_wake.set()
    return True


def public_view(notice):
    """Delivery status for the dashboard, without the destination or dedup key."""
    data = {name: notice[name] for name in ("id", "at", "kind", "upatch", "text", "facts",
                                            "send", "sent", "tries", "error")}
    data["exhausted"] = not data["sent"] and data["tries"] >= TRIES
    return data


def body(notice):
    """What the webhook gets. ``text`` alone is a whole message: chat services
    show it as it is."""
    return {"source": "depend-shirudo", "id": notice["id"], "at": notice["at"], "event": notice["kind"],
            "text": notice["text"], "upatch": notice["upatch"], "target": notice["target"],
            "fixes": notice["fixes"], "facts": notice["facts"]}


def deliver(args, log):
    """Send what is due. The lock is not held while sending."""
    if not args.notify_url:
        return
    now = time.time()
    due = [notice for notice in load(args.work)
           if notice["send"] and not notice["sent"] and notice["tries"] < TRIES
           and notice["next"] <= now]
    for notice in due:
        error = webhook.post(args.notify_url, body(notice))
        with LOCK:
            notices = load(args.work)
            for kept in notices:
                if kept["id"] == notice["id"] and kept["at"] == notice["at"]:
                    kept["tries"] += 1
                    kept["error"] = error
                    if error is None:
                        kept["sent"] = time.time()
                    else:
                        kept["next"] = time.time() + min(3600, 15 * 2 ** kept["tries"])
                        if kept["tries"] in (1, TRIES):
                            log(f"notice {kept['id']} was not delivered: {error}"
                                + ("; given up" if kept["tries"] == TRIES else "; trying again"))
            json_files.save(os.path.join(args.work, NOTICES), notices)
