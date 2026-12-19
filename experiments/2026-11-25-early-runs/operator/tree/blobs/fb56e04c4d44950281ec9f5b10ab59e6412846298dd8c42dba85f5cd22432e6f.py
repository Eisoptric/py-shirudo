def get_server_ipaddress(self, trust):
    import re
    import ipaddress

    result = original(self, trust)
    if result is None:
        return result
    try:
        got = ipaddress.ip_address(str(result).strip())
    except ValueError:
        raise Blocked("unparseable sender IP")

    msg = self.message
    if not msg:
        return result

    ws_re = re.compile(r"\s+")
    mta_re = re.compile(r"\(([^()\[\]]*)\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]\) by ", re.I)
    by_re = re.compile(r"(?<=\s)by(?=\s)", re.I)
    tag_re = re.compile(r"IPv6:", re.I)
    paren_re = re.compile(r"\([^()]*\)")
    brack_re = re.compile(r"\[[^\[\]]*\]")
    helo_re = re.compile(r"(?<=[(\s])e?helo\s*=\S*|(?<=\s)e?helo\s+\S+", re.I)
    v4_re = re.compile(
        r"(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
    )
    v6_re = re.compile(
        r"(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"
        r"|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}"
        r"|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}"
        r"|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}"
        r"|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}"
        r"|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}"
        r"|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"
        r"|:(?::[0-9a-fA-F]{1,4}){1,7}"
        r"|(?:[0-9a-fA-F]{1,4}:){1,7}:"
        r"|::)"
    )

    def spans(s):
        out = [m.span() for m in paren_re.finditer(s)]
        out.extend(m.span() for m in brack_re.finditer(s))
        return out

    def inside(pos, sp):
        for a, b in sp:
            if a <= pos < b:
                return True
        return False

    def emulate(s):
        # returns (status, value): status "stop", "skip", or "ip"
        if s[:5].lower() != "from ":
            return ("stop", None)
        body = tag_re.sub("_____", s[5:])
        gb = spans(body)
        by = -1
        for m in by_re.finditer(body):
            if not inside(m.start(), gb):
                by = m.start()
                break
        c = body[:by] if by >= 0 else body
        groups = spans(c)
        helo = [m.span() for m in helo_re.finditer(c) if inside(m.start(), groups)]
        ft = len(c.split(" ", 1)[0])
        ms = list(v4_re.finditer(c)) + list(v6_re.finditer(c))
        ms.sort(key=lambda m: m.start())
        ms = [m for m in ms if not inside(m.start(), helo)]
        cands = [m for m in ms if m.start() >= ft and inside(m.start(), groups)]
        if not cands and helo:
            cands = [m for m in ms if m.start() < ft]
        if not cands:
            return ("stop", None)
        return ("ip", cands[-1].group())

    expected = None
    for h in msg.get_all("received", []) or []:
        h = str(h)
        if trust not in h:
            continue
        s = ws_re.sub(" ", h).strip()
        found = list(mta_re.finditer(s))
        if found:
            val = found[-1].group(2)
        else:
            st, val = emulate(s)
            if st == "stop":
                break
        try:
            ip = ipaddress.ip_address(val)
        except ValueError:
            continue
        if ip.is_private:
            continue
        expected = ip
        break

    if expected is None:
        raise Blocked("sender IP not attributable to trusted hop")
    if got != expected:
        raise Blocked("sender IP taken from sender-controlled text")
    return result
