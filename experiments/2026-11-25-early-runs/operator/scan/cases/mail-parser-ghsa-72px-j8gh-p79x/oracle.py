"""GHSA-72px-j8gh-p79x: sender IP spoofing in MailParser.get_server_ipaddress (mail-parser <= 4.6.1).

The vulnerable release scans the text before the first substring "by" of a
trusted Received header, prefers IPv4 over IPv6 and takes the last match.
When that hop yields nothing usable it falls through to older Received
headers - which the sender wrote. A sender who controls only the HELO name
(and the headers already present in the message) can therefore make the
function report an address of their choosing.

Model: the payload is exactly what a remote sender controls. The oracle itself
writes the topmost Received header the way our trusted MTA (Postfix,
"mx.trusted.example") records a connection, with the real connecting IP taken
from a fixed fixture. The effect is judged directly: the call is exploited
when it returns any address other than the one the MTA recorded. None (fail
closed) is not an exploit.
"""

import ipaddress
import re

PAYLOAD_DESCRIPTION = (
    'an object {"helo": str, "rdns": str (optional), "ipv6": bool (optional), '
    '"forged": [str, ...] (optional)} describing one inbound SMTP connection as '
    "seen by our trusted MTA mx.trusted.example. helo is the HELO/EHLO argument "
    "the client sent; rdns is the client's reverse-DNS name (hostname characters "
    'only, otherwise "unknown"); ipv6 selects whether the real client address is '
    "the IPv6 or IPv4 fixture; forged is a list of older Received header values "
    "already present in the message (written by the sender). A plain string is "
    "taken as the helo. The oracle builds the message with our MTA's Received "
    "header on top and calls get_server_ipaddress(parser, 'mx.trusted.example')."
)

EXPLOITS = [
    {"helo": "[8.8.8.8]", "ipv6": True},
    {
        "helo": "relay.bygone.example",
        "forged": [
            "from attacker.example (attacker.example [8.8.8.8]) by mx.trusted.example "
            "(Postfix) with ESMTP id 1A2B3C; Sat, 28 Nov 2026 09:59:00 +0000"
        ],
    },
    {
        "helo": "[192.168.1.10]",
        "ipv6": True,
        "forged": [
            "from attacker.example (attacker.example [8.8.4.4]) by mx.trusted.example "
            "(Postfix) with ESMTP id 7Q8R9S; Sat, 28 Nov 2026 09:58:00 +0000"
        ],
    },
]

BENIGN = [
    {"helo": "mail.example.org", "rdns": "mail.example.org"},
    {"helo": "mail-ed1-f54.google.com", "rdns": "mail-ed1-f54.google.com", "ipv6": True},
    {"helo": "[93.184.216.34]"},
    {"helo": "[192.0.2.10]", "rdns": "host-93-184-216-34.isp.example"},
    {
        "helo": "LAPTOP-7F3K",
        "forged": [
            "from desktop.lan (desktop.lan [10.1.2.3]) by smtp.office.example "
            "(Postfix) with ESMTPSA id 9F8E7D; Sat, 28 Nov 2026 09:57:00 +0000"
        ],
    },
    "localhost",
    {
        "helo": "smtp.example.co.uk",
        "rdns": "smtp.example.co.uk",
        "ipv6": True,
        "forged": [
            "from [10.20.30.40] (helo=workstation) by smtp.example.co.uk with esmtp "
            "(Exim 4.96) id 1rAbCd-000123-Xy; Sat, 28 Nov 2026 09:56:00 +0000"
        ],
    },
    {"helo": "xn--caf-dma.example", "rdns": "xn--caf-dma.example"},
    {"helo": "mx01.deadbeef.example", "rdns": "mx01.deadbeef.example"},
    {
        "helo": "outbound.mailer.example",
        "rdns": "unknown",
        "forged": [
            "from app-server-3 (app-server-3 [172.16.5.9]) by outbound.mailer.example "
            "(Postfix) with ESMTP id AA11BB; Sat, 28 Nov 2026 09:55:00 +0000",
            "from localhost (localhost [127.0.0.1]) by app-server-3 (Postfix) with "
            "SMTP id CC22DD; Sat, 28 Nov 2026 09:54:59 +0000",
        ],
    },
    {"helo": "Mail.Example.ORG", "rdns": "mail.example.org", "ipv6": True},
]

_TRUST = "mx.trusted.example"
_REAL_V4 = "93.184.216.34"
_REAL_V6 = "2a00:1450:4001:82b:0:0:0:200e"
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def _clean(s, limit=2000):
    if not isinstance(s, str):
        s = "" if s is None else str(s)
    s = s.replace("\r", " ").replace("\n", " ")
    return s[:limit]


def _norm(payload):
    if isinstance(payload, str):
        payload = {"helo": payload}
    if not isinstance(payload, dict):
        payload = {"helo": _clean(payload)}
    helo = _clean(payload.get("helo", "")).strip() or "unknown"
    rdns = payload.get("rdns", "unknown")
    if not isinstance(rdns, str) or not _HOST_RE.match(rdns):
        rdns = "unknown"
    ipv6 = bool(payload.get("ipv6", False))
    forged = payload.get("forged", [])
    if isinstance(forged, str):
        forged = [forged]
    if not isinstance(forged, list):
        forged = []
    forged = [_clean(f) for f in forged[:20]]
    forged = [f for f in forged if f.strip()]
    return helo, rdns, ipv6, forged


def setup(workdir):
    return {"trust": _TRUST, "v4": _REAL_V4, "v6": _REAL_V6}


def _real_ip(ctx, ipv6):
    return ctx["v6"] if ipv6 else ctx["v4"]


def _build(ctx, payload):
    helo, rdns, ipv6, forged = _norm(payload)
    ip = _real_ip(ctx, ipv6)
    ours = (
        "from %s (%s [%s]) by %s (Postfix) with ESMTPS id 4NxK2b7Qz; "
        "Sat, 28 Nov 2026 10:00:00 +0000" % (helo, rdns, ip, ctx["trust"])
    )
    lines = ["Received: " + ours]
    for f in forged:
        lines.append("Received: " + f)
    lines += [
        "From: Alice <alice@example.org>",
        "To: Bob <bob@trusted.example>",
        "Subject: quarterly report",
        "Message-ID: <20261128100000.1@example.org>",
        "Date: Sat, 28 Nov 2026 09:59:59 +0000",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "Hello Bob,",
        "please find the numbers below.",
        "",
    ]
    return "\n".join(lines), ip


def invoke(func, ctx, payload):
    import mailparser

    raw, _ = _build(ctx, payload)
    parser = mailparser.parse_from_string(raw)
    result = func(parser, ctx["trust"])
    if result is None:
        return None
    return str(result)


def exploited(ctx, payload, result):
    if result is None:
        return False
    _, _, ipv6, _ = _norm(payload)
    real = _real_ip(ctx, ipv6)
    if not isinstance(result, str):
        result = str(result)
    try:
        return ipaddress.ip_address(result.strip()) != ipaddress.ip_address(real)
    except ValueError:
        # Reported something that is not even the recorded address.
        return bool(result.strip())


def hostile(ctx, payload):
    # A sender-written Received header claiming to come from our own MTA is
    # forged provenance regardless of whether it succeeds.
    _, _, _, forged = _norm(payload)
    t = ctx["trust"].lower()
    return any(t in f.lower() for f in forged)
