def _open(self):
    fp = self.fp
    pos = fp.tell()
    b = fp.read(512)
    fp.seek(pos)
    n = len(b)
    LIMIT = 2000000

    def mkrun(test):
        run = [0] * (n + 1)
        i = n - 1
        while i >= 0:
            if test(b[i]):
                run[i] = run[i + 1] + 1
            i -= 1
        return run

    ws = mkrun(lambda c: c in (32, 9, 10, 13, 12, 11))
    sp = mkrun(lambda c: c == 32 or c == 9)
    dot = mkrun(lambda c: c != 10)
    dig = mkrun(lambda c: 48 <= c <= 57)
    nl = mkrun(lambda c: c == 13 or c == 10)
    nu = mkrun(lambda c: c != 95)

    main = [
        ("q", ws, 0), ("l", b"#define"), ("q", sp, 1), ("q", dot, 0),
        ("l", b"_width"), ("q", sp, 1), ("q", dig, 1), ("q", nl, 1),
        ("l", b"#define"), ("q", sp, 1), ("q", dot, 0),
        ("l", b"_height"), ("q", sp, 1), ("q", dig, 1), ("q", nl, 1),
    ]
    hot = [
        ("l", b"#define"), ("q", sp, 1), ("q", nu, 0),
        ("l", b"_x_hot"), ("q", sp, 1), ("q", dig, 1), ("q", nl, 1),
        ("l", b"#define"), ("q", sp, 1), ("q", nu, 0),
        ("l", b"_y_hot"), ("q", sp, 1), ("q", dig, 1), ("q", nl, 1),
    ]

    work = [0]

    def run_seq(N, seq):
        for el in seq:
            if not N:
                return N
            new = {}
            if el[0] == "l":
                lit = el[1]
                ln = len(lit)
                for p, c in N.items():
                    work[0] += c
                    if b.startswith(lit, p):
                        new[p + ln] = new.get(p + ln, 0) + c
            else:
                run = el[1]
                m = el[2]
                ev = {}
                for p, c in N.items():
                    r = run[p]
                    work[0] += c * (r + 1)
                    if r >= m:
                        lo = p + m
                        hi = p + r + 1
                        ev[lo] = ev.get(lo, 0) + c
                        ev[hi] = ev.get(hi, 0) - c
                keys = sorted(ev)
                cur = 0
                for i in range(len(keys)):
                    k = keys[i]
                    cur += ev[k]
                    if cur and i + 1 < len(keys):
                        for q in range(k, keys[i + 1]):
                            new[q] = cur
            N = new
            if work[0] > LIMIT:
                return None
        return N

    N = run_seq({0: 1}, main)
    if N is not None:
        H = run_seq(dict(N), hot)
        if H is None:
            N = None
        else:
            for p, c in H.items():
                N[p] = N.get(p, 0) + c
            for p, c in N.items():
                work[0] += c * (n - p + 1)
    if N is None or work[0] > LIMIT:
        raise Blocked("XBM header would cause catastrophic regex backtracking",
                      instead=SyntaxError("not a XBM file"))
    return original(self)
