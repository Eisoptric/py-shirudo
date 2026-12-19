def __init__(self, message=None):
    if message is not None:
        import re
        ws = re.compile(r"\s+")
        seg_split = re.compile(r"[,<]")
        acost = 0
        for _name, hv in message.items():
            v = str(hv)
            if "<" not in v:
                continue
            for chunk in v.split(">"):
                i = chunk.find("<")
                if i == -1:
                    continue
                n = len(chunk)
                while i != -1:
                    acost += n - i
                    i = chunk.find("<", i + 1)
            if acost > 1000000:
                raise Blocked("angle-bracket padding (ReDoS)")
        cost = 0
        for name in ("from", "to", "cc", "bcc", "reply-to", "delivered-to"):
            vals = message.get_all(name) or ()
            for v in vals:
                v = str(v)
                variants = [v]
                if "=?" in v:
                    try:
                        d = decode_header_part(v)
                        if isinstance(d, str) and d != v:
                            variants.append(d)
                    except Exception:
                        pass
                for s in variants:
                    for seg in seg_split.split(s):
                        n = len(seg)
                        if n < 2:
                            continue
                        sq = 0
                        for m in ws.findall(seg):
                            k = len(m)
                            sq += k * k
                        cost += n * (n + sq)
                if cost > 10000000:
                    raise Blocked("address header padding (ReDoS)")
        rsq = 0
        for v in message.get_all("received") or ():
            for m in ws.findall(str(v)):
                k = len(m)
                rsq += k * k
        if rsq > 250000:
            raise Blocked("received header whitespace padding (ReDoS)")
    return original(self, message)
