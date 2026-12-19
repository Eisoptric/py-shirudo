"""GHSA-24mq-4vc6-2prf: silent header loss / uncaught exceptions in mail-parser.

MailParser.parse() builds its parsed `mail` dict by calling getattr(self, name)
for every header name in the message.  A header named after a method ("Parse",
...) puts a bound method object in the dict (mail_json raises TypeError);
__getattr__ folds '_' to '-' and interprets '_json'/'_raw' suffixes, so a header
named "Subject_json" is reported with Subject's value and "X_Spam_Flag"
vanishes; a message with no headers is falsy and every property returns ''.

The oracle judges the effect: it parses the payload independently with the
standard library, then checks that every header value (and a plain-text body)
really present in the message shows up in the parsed `mail` dict, that `mail`
is a dict, and that mail_json serialises without a non-MailParser exception.
"""

import email
import email.header

PAYLOAD_DESCRIPTION = (
    "a raw RFC 5322 email message as a string (or an object {\"raw\": str}); the "
    "oracle calls mailparser.parse_from_string(raw), which runs MailParser.parse, "
    "then inspects the parsed `mail` dict and mail_json."
)

BENIGN = [
    "From: Alice <alice@example.com>\r\nTo: bob@example.com\r\nSubject: Lunch tomorrow\r\n"
    "Date: Mon, 2 Sep 2024 10:00:00 +0000\r\nMessage-ID: <abc123@example.com>\r\n\r\n"
    "Shall we meet at noon?\r\n",
    "From: news@example.org\r\nTo: a@example.com, b@example.com\r\nCc: c@example.com\r\n"
    "Subject: Weekly digest\r\nX-Mailer: CoolMailer 2.1\r\nList-Id: <digest.example.org>\r\n\r\n"
    "Here is your digest.\r\n",
    "From: carol@example.net\r\nTo: dave@example.net\r\nSubject: A rather long subject\r\n"
    " that is folded onto a second line\r\nX-Priority: 3 (Normal)\r\n\r\nFolded subject test.\r\n",
    "From: eve@example.com\r\nTo: frank@example.com\r\nSubject: =?utf-8?q?Caf=C3=A9_menu?=\r\n"
    "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n"
    "Content-Transfer-Encoding: 8bit\r\n\r\nCroissants today\r\n",
    "Received: from mx.example.com (mx.example.com [192.0.2.10]) by mail.example.org "
    "with ESMTP id ABC123 for <g@example.org>; Mon, 2 Sep 2024 10:00:00 +0000\r\n"
    "From: g@example.org\r\nTo: h@example.org\r\nSubject: Relayed note\r\n"
    "Return-Path: <g@example.org>\r\n\r\nRelayed body text\r\n",
    "From: ivy@example.com\r\nTo: jack@example.com\r\nSubject: Report attached\r\n"
    "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"BOUND\"\r\n\r\n"
    "--BOUND\r\nContent-Type: text/plain\r\n\r\nSee the attachment.\r\n"
    "--BOUND\r\nContent-Type: application/octet-stream\r\n"
    "Content-Disposition: attachment; filename=\"report.bin\"\r\n"
    "Content-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--BOUND--\r\n",
    "From: kim@example.com\r\nTo: lee@example.com\r\nSubject: HTML newsletter\r\n"
    "MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"ALT\"\r\n\r\n"
    "--ALT\r\nContent-Type: text/plain\r\n\r\nPlain version\r\n"
    "--ALT\r\nContent-Type: text/html\r\n\r\n<p>HTML version</p>\r\n--ALT--\r\n",
    "From: \"Doe, John\" <john@example.com>\r\nTo: team@example.com\r\n"
    "Subject: Re: Re: Fwd: quarterly numbers\r\nIn-Reply-To: <prev42@example.com>\r\n"
    "References: <prev41@example.com> <prev42@example.com>\r\n\r\nNumbers look fine.\r\n",
    "From: ops@example.com\r\nTo: oncall@example.com\r\nSubject: Alert: disk 91% full\r\n"
    "X-Spam-Flag: NO\r\nX-Spam-Score: -1.2\r\nX-Custom-Header-With-Dashes: keep-me-123\r\n\r\n"
    "Disk usage on host db1 is high.\r\n",
    "From: m@example.com\r\nSubject: No recipient header\r\nX-Original-To: n@example.com\r\n\r\n"
    "Message without a To header.\r\n",
    "From: o@example.com\r\nTo: p@example.com\r\nSubject: Empty body\r\n\r\n",
]

EXPLOITS = [
    "Parse: marker-parse-7f3a\r\n\r\nbody\r\n",
    "From: Real Sender <real@good.example>\r\nSubject: innocuous\r\n"
    "Subject_json: MALWARE-C2 http://evil.example/payload.exe\r\n"
    "X_Spam_Flag: SPAMFLAG-YES-91\r\n\r\nbody\r\n",
    "Click http://evil.example/pay.exe now\r\n",
]

_SKIP = {
    "from", "to", "cc", "bcc", "reply-to", "delivered-to", "date", "received",
    "content-type", "content-transfer-encoding", "mime-version", "content-disposition",
}

_COLLIDING = {
    "parse", "message", "write_attachments", "from_file", "from_file_obj",
    "from_file_msg", "from_string", "from_bytes", "get_server_ipaddress",
}


def _raw(payload):
    if isinstance(payload, dict):
        payload = payload.get("raw", "")
    if not isinstance(payload, str):
        payload = str(payload)
    return payload


def _norm(s):
    return " ".join(str(s).split())


def _strings(o, out, depth=0):
    if depth > 20:
        return
    if isinstance(o, str):
        out.append(_norm(o))
    elif isinstance(o, dict):
        for v in o.values():
            _strings(v, out, depth + 1)
    elif isinstance(o, (list, tuple, set)):
        for v in o:
            _strings(v, out, depth + 1)


def _decoded(v):
    try:
        return str(email.header.make_header(email.header.decode_header(str(v))))
    except Exception:
        return str(v)


def setup(workdir):
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    import mailparser
    from mailparser.exceptions import MailParserError

    raw = _raw(payload)
    parsed = mailparser.parse_from_string(raw)

    try:
        mail = parsed.mail
    except MailParserError:
        mail = None
    mail_type = type(mail).__name__

    json_error = None
    try:
        parsed.mail_json
    except MailParserError:
        pass
    except Exception as e:
        json_error = type(e).__name__

    strings = []
    if isinstance(mail, dict):
        _strings(mail, strings)
    blob = "\n".join(strings)

    ref = email.message_from_string(raw)
    lost = []
    for name, value in ref.items():
        if name.lower() in _SKIP:
            continue
        candidates = set()
        for v in (_norm(value), _norm(_decoded(value))):
            if v:
                candidates.add(v)
                s = v.strip().strip("<>").strip()
                if s:
                    candidates.add(s)
        if not candidates:
            continue
        if not any(c in blob for c in candidates):
            lost.append(name)
    lost = sorted(set(lost))

    body_lost = False
    if not ref.is_multipart() and ref.get_content_maintype() == "text":
        cte = (ref.get("Content-Transfer-Encoding") or "").lower().strip()
        if cte in ("", "7bit", "8bit"):
            body = ref.get_payload()
            if isinstance(body, str):
                lines = [_norm(l) for l in body.splitlines() if l.strip()]
                if lines and lines[0] not in blob:
                    body_lost = True

    return {
        "mail_type": mail_type,
        "json_error": json_error,
        "lost": lost,
        "body_lost": body_lost,
    }


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(
        result.get("mail_type") != "dict"
        or result.get("json_error")
        or result.get("lost")
        or result.get("body_lost")
    )


def side_effect(ctx, payload):
    return False


def hostile(ctx, payload):
    try:
        raw = _raw(payload)
        msg = email.message_from_string(raw)
    except Exception:
        return False
    if raw.strip() and len(msg.keys()) == 0:
        return True
    for name in msg.keys():
        low = name.lower()
        if "_" in low:
            return True
        if low in _COLLIDING:
            return True
    return False
