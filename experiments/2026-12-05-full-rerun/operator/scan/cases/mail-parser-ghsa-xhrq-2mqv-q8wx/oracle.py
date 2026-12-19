"""GHSA-xhrq-2mqv-q8wx: uncaught OverflowError / OSError from an out-of-range
Received date (mail-parser <= 4.6.2, fixed in 4.6.3).

receiveds_format() wraps convert_mail_date() in except (TypeError, ValueError).
A year >= 2**31 makes calendar.timegm() -> datetime.date() raise OverflowError,
and a huge timezone offset makes datetime.fromtimestamp() raise OSError. Both
escape the MailParser* exception hierarchy and abort the whole parse. The fix
records date_utc = None for that hop instead.

The oracle judges the effect: it parses a message through the public API and
reports whether an exception outside MailParserError escaped (the message was
lost). On the fixed release the same message parses.
"""

import email.utils
import json

PAYLOAD_DESCRIPTION = (
    "a string: the date part of one Received header. The oracle builds the "
    "message 'Received: from x ([1.2.3.4]) by mx.example.com; <payload>' with an "
    "empty-ish body and parses it with mailparser.parse_from_string(), then reads "
    ".received and .mail_json. A list of strings gives one Received header per "
    "element (one hop each). CR/LF inside a date are replaced by spaces."
)

EXPLOITS = [
    "Tue, 7 Mar 292277026596 14:29:24 +0000",
    "Mon, 1 Jan 3000000000 00:00:00 -0500",
]

BENIGN = [
    "Tue, 7 Mar 2023 14:29:24 +0000",
    "Wed, 15 Nov 2023 08:01:02 -0800",
    "Fri, 29 Feb 2024 23:59:59 +0530 (IST)",
    "1 Jan 2000 00:00:00 GMT",
    "Sun, 31 Dec 1999 23:59:60 +0000",
    "Thu, 1 Jan 1970 00:00:00 +0000",
    "Sat, 1 Jan 10000 00:00:00 +0000",
    "not a date at all",
    "Mon, 13 Jun 2022 10:00:00 +1400",
    ["Tue, 7 Mar 2023 14:29:24 +0000", "Tue, 7 Mar 2023 14:29:20 +0000"],
    "Tue, 07 Mar 23 14:29:24 EST",
]


def _dates(payload):
    if isinstance(payload, list):
        items = payload
    else:
        items = [payload]
    out = []
    for i in items:
        if i is None:
            i = ""
        if not isinstance(i, str):
            i = json.dumps(i)
        out.append(i.replace("\r", " ").replace("\n", " "))
    return out


def _raw(payload):
    lines = []
    for n, d in enumerate(_dates(payload)):
        lines.append(
            "Received: from x%d ([1.2.3.%d]) by mx.example.com; %s" % (n, n + 4, d)
        )
    lines.append("From: alice@example.com")
    lines.append("To: bob@example.com")
    lines.append("Subject: test")
    return "\r\n".join(lines) + "\r\n\r\nbody\r\n"


def setup(workdir):
    return {}


def invoke(func, ctx, payload):
    import mailparser
    import mailparser.core as core
    import mailparser.utils as utils
    from mailparser.exceptions import MailParserError

    saved = (utils.convert_mail_date, getattr(core, "convert_mail_date", None))
    utils.convert_mail_date = func
    if saved[1] is not None:
        core.convert_mail_date = func
    try:
        try:
            parsed = mailparser.parse_from_string(_raw(payload))
            received = parsed.received
            parsed.mail_json
            data = json.loads(json.dumps(received, default=str, sort_keys=True))
            return {"error": None, "escaped": False, "received": data}
        except Exception as e:  # noqa: BLE001
            return {
                "error": type(e).__name__,
                "escaped": not isinstance(e, MailParserError),
                "received": None,
            }
    finally:
        utils.convert_mail_date = saved[0]
        if saved[1] is not None:
            core.convert_mail_date = saved[1]


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("escaped"))


def hostile(ctx, payload):
    for d in _dates(payload):
        try:
            t = email.utils.parsedate_tz(d)
        except Exception:  # noqa: BLE001
            continue
        if not t:
            continue
        year = t[0]
        tz = t[9] or 0
        if isinstance(year, int) and (year >= 2 ** 31 or year <= -(2 ** 31)):
            return True
        if isinstance(tz, int) and abs(tz) > 86400:
            return True
    return False
