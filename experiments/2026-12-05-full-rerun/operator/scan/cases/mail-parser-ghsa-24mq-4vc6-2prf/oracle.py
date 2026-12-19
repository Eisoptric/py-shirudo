"""GHSA-24mq-4vc6-2prf: header names resolved via attribute lookup / name folding,
and header-less messages skipped, in mailparser.core.MailParser.parse (< 4.6.2).

Effects judged (never the look of the input):
  * a header's own value is missing from (or replaced in) the parsed `mail` dict
    (Subject_json -> value of Subject, X_Spam_Flag -> '', Headers -> dict ...);
  * a non-data object (bound method, Message) lands in `mail`
    (header named after a method: Parse, Message, From_String ...);
  * `mail` is not a dict / `attachments` not a list / the plain-text body is
    dropped (message with no headers is falsy, parse() returns early).
The expected content is computed independently with the stdlib email parser.
"""

import datetime
import email
import re
from email.header import decode_header, make_header

import mailparser
from mailparser.core import MailParser

try:
    from mailparser.const import ADDRESSES_HEADERS as _ADDR
except Exception:  # pragma: no cover
    _ADDR = {"from", "to", "cc", "bcc", "reply-to", "delivered-to"}

PAYLOAD_DESCRIPTION = (
    "a raw RFC 5322 email message as a string (CRLF or LF line endings). "
    'An object {"raw": str} is accepted too, as is a list of strings taken as the '
    "message lines. The oracle parses it with mailparser.parse_from_string(), which "
    "runs MailParser.parse, and checks that every header value and the text body "
    "survive into the parsed result."
)

EXPLOITS = [
    "Parse: x\r\n\r\n",
    (
        "From: Real Sender <real@good.example>\r\n"
        "Subject: innocuous\r\n"
        "Subject_json: MALWARE-C2 http://evil.example/payload.exe\r\n"
        "X_Spam_Flag: YES\r\n"
        "\r\n"
        "body\r\n"
    ),
    "Click http://evil.example/pay.exe now\r\n",
]

BENIGN = [
    (
        "From: Alice Example <alice@example.com>\r\n"
        "To: Bob <bob@example.org>\r\n"
        "Subject: Lunch on Friday?\r\n"
        "Date: Mon, 2 Dec 2024 10:00:00 +0000\r\n"
        "Message-ID: <20241202100000.1234@example.com>\r\n"
        "\r\n"
        "Hi Bob, are you free for lunch on Friday?\r\n"
    ),
    (
        "From: news@example.com\r\n"
        "To: reader@example.org\r\n"
        "Subject: Weekly digest\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/alternative; boundary=\"ALT-BOUNDARY\"\r\n"
        "\r\n"
        "--ALT-BOUNDARY\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        "This week: three new articles.\r\n"
        "--ALT-BOUNDARY\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "\r\n"
        "<p>This week: <b>three</b> new articles.</p>\r\n"
        "--ALT-BOUNDARY--\r\n"
    ),
    (
        "From: billing@example.com\r\n"
        "To: customer@example.org\r\n"
        "Subject: Invoice attached\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n"
        "\r\n"
        "--BOUND\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        "Please find the invoice attached.\r\n"
        "--BOUND\r\n"
        "Content-Type: application/pdf; name=\"invoice.pdf\"\r\n"
        "Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n"
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        "JVBERi0xLjQK\r\n"
        "--BOUND--\r\n"
    ),
    (
        "From: chef@example.com\r\n"
        "To: guests@example.org\r\n"
        "Subject: =?utf-8?q?Caf=C3=A9_menu?=\r\n"
        "\r\n"
        "Today's menu is attached below.\r\n"
    ),
    (
        "From: ci@example.com\r\n"
        "To: dev@example.org\r\n"
        "Subject: Build finished\r\n"
        "X-Tag: build\r\n"
        "X-Tag: nightly\r\n"
        "\r\n"
        "Build 42 passed.\r\n"
    ),
    (
        "From: pm@example.com\r\n"
        "To: team@example.org\r\n"
        "Subject: A rather long subject line that has been folded by the\r\n"
        " sending client onto a second line\r\n"
        "\r\n"
        "See subject.\r\n"
    ),
    (
        "From: list@example.com\r\n"
        "To: member@example.org\r\n"
        "Subject: Mailing list post\r\n"
        "X-Mailer: ExampleMail 5.1\r\n"
        "X-Priority: 3 (Normal)\r\n"
        "List-Unsubscribe: <mailto:unsubscribe@example.com>\r\n"
        "MIME-Version: 1.0\r\n"
        "\r\n"
        "A post to the list.\r\n"
    ),
    (
        "Received: from mx.example.com (mx.example.com [203.0.113.5]) by mail.example.org"
        " with ESMTP id abc123; Mon, 2 Dec 2024 10:00:00 +0000\r\n"
        "From: Carol <carol@example.com>\r\n"
        "Reply-To: support@example.com\r\n"
        "To: dave@example.org\r\n"
        "Subject: Re: your ticket\r\n"
        "\r\n"
        "We have looked into your ticket.\r\n"
    ),
    "Subject: ping\r\n\r\n",
    (
        "From: hans@example.de\r\n"
        "To: anna@example.org\r\n"
        "Subject: Grüße aus Köln\r\n"
        "\r\n"
        "Hello from Cologne.\r\n"
    ),
    (
        "From: promo@example.com\r\n"
        "To: user@example.org\r\n"
        "Subject: HTML only\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "\r\n"
        "<html><body><p>Hello</p></body></html>\r\n"
    ),
    (
        "From: qp@example.com\r\n"
        "To: user@example.org\r\n"
        "Subject: Quoted printable\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "Content-Transfer-Encoding: quoted-printable\r\n"
        "\r\n"
        "A line with an equals sign =3D here.\r\n"
    ),
]

# Names that the fixed release computes itself (and so may shadow a header of
# the same name in `mail`) or reserves for defect metadata: not judged.
_SKIP_KEYS = {
    "attachments", "body", "date", "received", "timezone", "to_domains",
    "defects", "defects_categories", "has_defects",
}

_OK_TYPES = (
    str, bytes, int, float, bool, list, tuple, dict, set,
    datetime.datetime, datetime.date, type(None),
)


def _raw(payload):
    if isinstance(payload, str):
        return payload
    if isinstance(payload, dict):
        r = payload.get("raw", "")
        return r if isinstance(r, str) else str(r)
    if isinstance(payload, list):
        return "\r\n".join(str(x) for x in payload)
    if payload is None:
        return ""
    return str(payload)


def _norm(s):
    return re.sub(r"\s+", "", s)


def _flatten(v, depth=0):
    if depth > 6:
        return ""
    if isinstance(v, str):
        return v
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    if isinstance(v, bool) or isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, (list, tuple, set)):
        return " ".join(_flatten(x, depth + 1) for x in v)
    if isinstance(v, dict):
        return " ".join(
            _flatten(k, depth + 1) + " " + _flatten(x, depth + 1) for k, x in v.items()
        )
    return ""


def _decoded(v):
    s = v if isinstance(v, str) else str(v)
    try:
        d = str(make_header(decode_header(s)))
    except Exception:
        d = s
    return s, d


_ERR = object()


def _safe(fn):
    try:
        return fn()
    except Exception:
        return _ERR


def setup(workdir):
    names = set()
    for n in dir(MailParser):
        if n.startswith("_"):
            continue
        names.add(n.lower())
    names -= {"attachments", "body", "date", "received", "timezone", "to_domains"}
    return {"attr_names": names}


def _call_parse(func, raw):
    orig = MailParser.__dict__.get("parse")
    replaced = False
    if func is not None and func is not orig:
        if callable(func):
            import types
            if isinstance(func, types.FunctionType):
                MailParser.parse = func
            else:
                def _wrapped(self, _f=func):
                    return _f(self)
                MailParser.parse = _wrapped
            replaced = True
    try:
        return mailparser.parse_from_string(raw)
    finally:
        if replaced:
            MailParser.parse = orig


def invoke(func, ctx, payload):
    raw = _raw(payload)
    obj = _call_parse(func, raw)
    msg = email.message_from_string(raw)

    mail = _safe(lambda: obj.mail)
    att = _safe(lambda: obj.attachments)
    body = _safe(lambda: obj.body)

    result = {
        "mail_type": "error" if mail is _ERR else type(mail).__name__,
        "attachments_type": "error" if att is _ERR else type(att).__name__,
        "bad_values": [],
        "lost_headers": [],
        "body_lost": False,
    }

    mail_d = mail if isinstance(mail, dict) else {}
    for k in sorted(mail_d, key=lambda x: str(x)):
        v = mail_d[k]
        if not isinstance(v, _OK_TYPES):
            result["bad_values"].append([str(k), type(v).__name__])

    lost = []
    for name, value in msg.items():
        key = name.lower()
        if key in _SKIP_KEYS or key in _ADDR:
            continue
        s, d = _decoded(value)
        ns, nd = _norm(s), _norm(d)
        if not ns and not nd:
            continue
        hay = _norm(_flatten(mail_d.get(key)))
        if (ns and ns in hay) or (nd and nd in hay):
            continue
        lost.append(name)
    result["lost_headers"] = sorted(set(lost))

    try:
        if (
            not msg.is_multipart()
            and msg.get_content_type() == "text/plain"
            and str(msg.get("Content-Transfer-Encoding", "") or "").strip().lower()
            in ("", "7bit", "8bit")
        ):
            p = msg.get_payload()
            if isinstance(p, str):
                exp = _norm(p)
                if exp:
                    got = _norm(body) if isinstance(body, str) else ""
                    result["body_lost"] = exp not in got
    except Exception:
        pass

    return result


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(
        result.get("mail_type") != "dict"
        or result.get("attachments_type") != "list"
        or result.get("bad_values")
        or result.get("lost_headers")
        or result.get("body_lost")
    )


def hostile(ctx, payload):
    raw = _raw(payload)
    try:
        msg = email.message_from_string(raw)
    except Exception:
        return False
    keys = msg.keys()
    if len(keys) == 0 and raw.strip():
        return True
    names = ctx.get("attr_names", set()) if isinstance(ctx, dict) else set()
    for k in keys:
        lk = k.lower()
        if "_" in k or lk in names:
            return True
    return False
