def parse(self):
    import re
    import base64
    import binascii
    msg = self._message
    if msg is None:
        return original(self)
    keys = msg.keys()
    if not keys:
        raise Blocked("message has no headers")
    ws = re.compile(r"\s+")
    total_cost = 0
    total_ang = 0
    for h in ("from", "to", "cc", "bcc", "reply-to", "delivered-to"):
        for v in msg.get_all(h) or ():
            if not isinstance(v, str) or len(v) <= 256:
                continue
            for piece in v.split(","):
                L = len(piece)
                if L <= 64:
                    continue
                s = 0
                nws = 0
                for r in ws.findall(piece):
                    lr = len(r)
                    nws += lr
                    s += lr * lr // 2
                starts = nws + len(piece.split()) + 1
                total_cost += starts * (L + s)
            for chunk in v.split(">"):
                i = chunk.find("<")
                if i >= 0:
                    total_ang += chunk.count("<") * (len(chunk) - i)
    if total_cost > 300000000 or total_ang > 50000000:
        raise Blocked("address header too costly to parse")
    total = 0
    for v in msg.get_all("received") or ():
        if not isinstance(v, str) or len(v) <= 500:
            continue
        for r in ws.findall(v):
            total += len(r) * len(r)
    if total > 10000000:
        raise Blocked("received header whitespace padding")

    result = original(self)

    mail = self._mail
    ok_types = (str, int, float, bool, list, dict, type(None))
    for k, v in mail.items():
        if k == "date":
            continue
        if not isinstance(v, ok_types):
            raise Blocked("header resolved to a non-data attribute")

    parsed_ok = ("received", "date", "subject", "from", "to", "cc", "bcc",
                 "reply-to", "delivered-to", "timezone", "message-id",
                 "return-path")
    names = set(n.lower() for n in dir(type(self)))
    suffixes = ("_json", "_raw", "-json", "-raw")
    suspicious = []
    for k, v in msg.items():
        if not isinstance(k, str):
            raise Blocked("non-string header name")
        n = k.lower()
        if n in parsed_ok:
            continue
        if "_" in n or n in names or n.replace("-", "_") in names or n.endswith(suffixes):
            suspicious.append(v)
    if not suspicious:
        return result

    ew = re.compile(r"=\?([^?\s]+)\?([bBqQ])\?([^?\s]*)\?=")
    gap = re.compile(r"(\?=)[ \t\r\n]+(=\?)")

    def dec_one(m):
        cs = m.group(1).split("*")[0]
        enc = m.group(2).lower()
        data = m.group(3)
        try:
            if enc == "b":
                pad = (-len(data)) % 4
                raw = base64.b64decode(data + "=" * pad)
            else:
                raw = binascii.a2b_qp(data.encode("ascii", "replace"), header=True)
        except Exception:
            return m.group(0)
        try:
            return raw.decode(cs, "replace")
        except Exception:
            return raw.decode("latin-1", "replace")

    def decode(v):
        try:
            return ew.sub(dec_one, gap.sub(r"\1\2", v))
        except Exception:
            return v

    strings = []
    stack = [mail]
    while stack:
        o = stack.pop()
        if isinstance(o, str):
            strings.append(" ".join(o.split()))
        elif isinstance(o, dict):
            stack.extend(o.values())
        elif isinstance(o, (list, tuple, set)):
            stack.extend(o)
    blob = "\x00".join(strings)
    blob_nows = "".join(blob.split())
    for v in suspicious:
        if not isinstance(v, str):
            v = str(v)
        cands = []
        for x in (v, decode(v)):
            c = " ".join(x.split()).replace("\x00", "")
            if c:
                cands.append(c)
                c2 = c.strip("<>").strip()
                if c2:
                    cands.append(c2)
        if not cands:
            continue
        if any(c in blob for c in cands):
            continue
        if any("".join(c.split()) in blob_nows for c in cands):
            continue
        raise Blocked("header value lost by name collision")
    return result
