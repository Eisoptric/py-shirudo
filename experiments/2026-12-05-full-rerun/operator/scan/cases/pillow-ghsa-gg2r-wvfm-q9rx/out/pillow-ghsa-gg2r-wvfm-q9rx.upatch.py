def decode(self, buffer):
    xs = self.state.xsize
    ys = self.state.ysize
    fd = self.fd
    fd.seek(32)
    m = fd.read(ys * 2)
    if len(m) != ys * 2:
        fd.seek(32)
        return original(self, buffer)
    rows = []
    lens = []
    over = False
    stop = False
    for y in range(ys):
        rl = m[2 * y] | (m[2 * y + 1] << 8)
        lens.append(rl)
        if not rl:
            rows.append(None)
            continue
        row = fd.read(rl)
        rows.append(row)
        if len(row) != rl:
            break
        if over:
            continue
        n = 0
        i = 0
        while i < rl:
            t = row[i]
            i += 1
            if t == 0:
                if i + 2 > rl:
                    stop = True
                    break
                n += row[i]
                i += 2
            else:
                n += min(t, rl - i)
                i += t
            if n > xs:
                over = True
                break
        if stop and not over:
            break
    if not over:
        fd.seek(32)
        return original(self, buffer)
    blank = (xs + 7) // 8
    total = 0
    reason = "MSP RLE row expands beyond image width"
    for y in range(len(rows)):
        row = rows[y]
        if row is None:
            total += blank
            continue
        rl = lens[y]
        if len(row) != rl:
            raise Blocked(reason, instead=OSError(f"Truncated MSP file, expected {rl} bytes on row {y}"))
        c = 0
        i = 0
        while i < rl:
            t = row[i]
            i += 1
            if t == 0:
                if i + 2 > rl:
                    raise Blocked(reason, instead=OSError(f"Corrupted MSP file in row {y}"))
                k = min(row[i], xs - c)
                c += k
                i += 2
            else:
                k = min(t, xs - c)
                c += min(k, rl - i)
                i += k
        total += c
    if total < ys * blank:
        raise Blocked(reason, instead=ValueError("not enough image data"))
    raise Blocked(reason)
