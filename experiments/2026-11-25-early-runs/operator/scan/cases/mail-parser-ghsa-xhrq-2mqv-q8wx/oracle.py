"""GHSA-xhrq-2mqv-q8wx: uncaught OverflowError / OSError on an out-of-range
Received date in mail-parser (<= 4.6.2, fixed in 4.6.3).

receiveds_format() calls convert_mail_date() on the trailing date of every
Received header but only catches TypeError/ValueError. A year whose epoch
seconds overflow int64, or a huge timezone offset, makes calendar.timegm() /
datetime.fromtimestamp() raise OverflowError or OSError, which escapes the
MailParser* exception hierarchy and aborts the parse of the whole message.

The oracle parses a minimal message through the public API
(mailparser.parse_from_string) and judges the effect: did the parse get
aborted by an exception that is not a MailParserError?
"""

import email.utils

PAYLOAD_DESCRIPTION = (
    "a string: the date that ends a Received header, e.g. "
    "'Tue, 7 Mar 2023 14:29:24 +0000'. The oracle parses the message "
    "'Received: from x ([1.2.3.4]) by mx.victim.com; <date>' + body with "
    "mailparser.parse_from_string() and reads the hops' date_utc. An object "
    '{"date": str} is the same; {"received": str} gives the full Received '
    "header value; a list of strings gives one Received header (hop) per date. "
    "Newlines inside a value are replaced by spaces."
)

EXPLOITS = [
    "Tue, 7 Mar 292277026596 14:29:24 +0000",
    "Tue, 7 Mar 2023 14:29:24 -99999999999999999999",
]

BENIGN = [
    "Tue, 7 Mar 2023 14:29:24 +0000",
    "Mon, 1 Jan 2024 00:00:00 -0800",
    "Fri, 31 Dec 1999 23:59:59 +0530",
    "Tue, 7 Mar 2023 14:29:24 +0000 (UTC)",
    "7 Mar 2023 14:29:24 GMT",
    "Tue, 07 Mar 23 14:29:24 EST",
    "Sat, 29 Feb 2020 12:00:00 +1400",
    "Thu, 1 Jan 1970 00:00:00 +0000",
    "Tue, 19 Jan 2038 03:14:08 +0000",
    "Fri, 31 Dec 9999 12:00:00 +0000",
    "not a date at all",
    ["Tue, 7 Mar 2023 14:29:30 +0000", "Tue, 7 Mar 2023 14:29:24 +0000"],
]

_PREFIX = "from x ([1.2.3.4]) by mx.victim.com; "


def _clean(s):
    if not isinstance(s, str):
        s = "" if s is None else str(s)
    return s.replace("\r", " ").replace("\n", " ")


def _headers(payload):
    """Return a list of Received header values."""
    if isinstance(payload, list):
        out = []
        for item in payload:
            out.extend(_headers(item))
        return out
    if isinstance(payload, dict):
        if "received" in payload:
            return [_clean(payload.get("received"))]
        return [_PREFIX + _clean(payload.get("date", ""))]
    return [_PREFIX + _clean(payload)]


def _dates(payload):
    out = []
    for h in _headers(payload):
        out.append(h.rsplit(";", 1)[-1].strip())
    return out


def setup(workdir):
    return {}


def invoke(func, ctx, payload):
    import mailparser
    import mailparser.utils as mu
    from mailparser.exceptions import MailParserError

    try:
        import mailparser.core as mc
    except Exception:  # pragma: no cover
        mc = None

    raw = "".join(f"Received: {h}\r\n" for h in _headers(payload))
    raw += "Subject: test\r\n\r\nbody\r\n"

    saved_u = getattr(mu, "convert_mail_date", None)
    saved_c = getattr(mc, "convert_mail_date", None) if mc else None
    if func is not None:
        mu.convert_mail_date = func
        if mc is not None and saved_c is not None:
            mc.convert_mail_date = func
    try:
        try:
            parser = mailparser.parse_from_string(raw)
            hops = parser.received
            _ = parser.mail_json
            dates = []
            for hop in hops or []:
                if isinstance(hop, dict):
                    d = hop.get("date_utc")
                    dates.append(None if d is None else str(d))
                else:
                    dates.append(str(hop))
            return {"aborted": False, "error": None, "in_hierarchy": None,
                    "date_utc": dates}
        except Exception as e:  # the vulnerability manifests as an exception
            return {"aborted": True, "error": type(e).__name__,
                    "in_hierarchy": isinstance(e, MailParserError),
                    "date_utc": None}
    finally:
        if saved_u is not None:
            mu.convert_mail_date = saved_u
        if mc is not None and saved_c is not None:
            mc.convert_mail_date = saved_c


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("aborted")) and result.get("in_hierarchy") is False


def side_effect(ctx, payload):
    return False


def hostile(ctx, payload):
    import datetime
    for d in _dates(payload):
        try:
            t = email.utils.parsedate_tz(d)
        except Exception:
            return True
        if t is None:
            continue
        try:
            if abs(int(t[0])) > 9999:
                return True
            if t[9] is not None and abs(int(t[9])) > 48 * 3600:
                return True
            ts = email.utils.mktime_tz(t)
            datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
        except (OverflowError, OSError):
            return True
        except Exception:
            pass
    return False
