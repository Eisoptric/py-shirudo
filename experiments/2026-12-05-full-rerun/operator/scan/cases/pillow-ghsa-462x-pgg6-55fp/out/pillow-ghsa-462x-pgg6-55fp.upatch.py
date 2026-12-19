def _load_libtiff(self):
    fp = self.fp
    data = None
    try:
        if hasattr(fp, "getvalue"):
            data = fp.getvalue()
        else:
            pos0 = fp.tell()
            try:
                fp.seek(0)
                data = fp.read()
            finally:
                fp.seek(pos0)
        data = bytes(data)
    except Exception:
        data = None

    def refuse(reason):
        # The fixed release only zero-fills the buffer; if the unpatched
        # decoder raises on this input, the fixed one raises the same thing.
        try:
            original(self)
        except Blocked:
            raise
        except Exception as e:
            raise Blocked(reason, instead=e)
        try:
            self.im = None
        except Exception:
            pass
        raise Blocked(reason)

    ent = {}
    if data is not None:
        try:
            L0 = len(data)
            bo = "little" if data[:2] == b"II" else "big"
            magic = int.from_bytes(data[2:4], bo)
            big = magic == 43
            ifd = None
            try:
                ifd = int(self.tag_v2.offset)
            except Exception:
                ifd = None
            if ifd is None:
                ifd = int.from_bytes(data[8:16] if big else data[4:8], bo)
            if big:
                cnt = int.from_bytes(data[ifd:ifd + 8], bo)
                p = ifd + 8
                esz = 20
                isz = 8
            else:
                cnt = int.from_bytes(data[ifd:ifd + 2], bo)
                p = ifd + 2
                esz = 12
                isz = 4
            if cnt > 65535:
                cnt = 65535
            sizes = {1: 1, 3: 2, 4: 4, 6: 1, 8: 2, 9: 4, 13: 4, 16: 8, 17: 8, 18: 8}
            signed = (6, 8, 9, 17)
            for k in range(cnt):
                e = p + k * esz
                if e + esz > L0:
                    break
                tag = int.from_bytes(data[e:e + 2], bo)
                typ = int.from_bytes(data[e + 2:e + 4], bo)
                n = int.from_bytes(data[e + 4:e + 4 + isz], bo)
                vf = e + 4 + isz
                sz = sizes.get(typ)
                if sz is None or n == 0 or n > (1 << 20):
                    ent.setdefault(tag, []).append(None)
                    continue
                tot = sz * n
                if tot <= isz:
                    vo = vf
                else:
                    vo = int.from_bytes(data[vf:vf + isz], bo)
                if vo + tot > L0:
                    ent.setdefault(tag, []).append(None)
                    continue
                sg = typ in signed
                vals = [int.from_bytes(data[vo + m * sz:vo + (m + 1) * sz], bo, signed=sg) for m in range(n)]
                ent.setdefault(tag, []).append(vals)
        except Exception:
            ent = {}

    def pv(v):
        if isinstance(v, bool):
            return None
        if isinstance(v, int):
            return [v]
        if isinstance(v, (tuple, list)):
            out = []
            for x in v:
                if isinstance(x, int) and not isinstance(x, bool):
                    out.append(x)
                else:
                    return None
            return out if out else None
        return None

    try:
        tags = self.tag_v2
        for t in (256, 257, 258, 259, 262, 266, 273, 277, 278, 279, 284, 293, 322, 323, 324, 325):
            try:
                v = pv(tags.get(t))
            except Exception:
                v = None
            if v is not None:
                lst = ent.setdefault(t, [])
                if v not in lst:
                    lst.append(v)
    except Exception:
        pass

    def allv(tag):
        return [v[0] for v in ent.get(tag, ()) if v]

    def posv(tag):
        return [x for x in allv(tag) if x > 0]

    def uniq(xs):
        out = []
        for x in xs:
            if x not in out:
                out.append(x)
        return out

    comps = set(allv(259))
    tiled = bool(posv(322) or posv(323))
    try:
        rawmode = self.tile[0][3][0]
    except Exception:
        rawmode = None

    planars = allv(284) or [1]
    if tiled and rawmode and any(x != 2 for x in planars):
        spps = posv(277) or [1]
        bmins = []
        for v in ent.get(258, ()):
            if v:
                ps = [x for x in v if x > 0]
                if ps:
                    bmins.append(min(ps))
        if not bmins:
            bmins = [1]
        stored = min(spps) * min(bmins)
        if stored >= 8:
            nb = None
            for k in range(1, 17):
                try:
                    Image.frombytes(self.mode, (1, 1), bytes(k), "raw", rawmode)
                    nb = k
                    break
                except Exception:
                    pass
            if nb and nb * 8 > stored:
                raise Blocked("tile row size exceeds tile buffer", instead=OSError(-2))

    if (7 in comps or 4 in comps) and data is None:
        refuse("cannot inspect JPEG/G4 strips")

    if 7 in comps:
        L = len(data)
        W = max(posv(256) + [self.size[0]])
        H = max(posv(257) + [self.size[1]])
        geos = []
        if tiled:
            tws = posv(322) or posv(323)
            ths = posv(323) or posv(322)
            for tw in tws:
                for th in ths:
                    geos.append((1, tw, th))
        else:
            rl = [r if r <= H else H for r in posv(278)] or [H]
            for r in rl:
                geos.append((0, r, 0))
        sofs = (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF)
        cache = {}

        def sof(off):
            if off in cache:
                return cache[off]
            res = None
            end = min(L, off + (16 << 20))
            if data[off:off + 2] == b"\xff\xd8":
                p = off + 2
                for _ in range(100000):
                    p = data.find(b"\xff", p, end)
                    if p < 0:
                        break
                    q = p + 1
                    while q < end and data[q] == 0xFF:
                        q += 1
                    if q >= end:
                        break
                    m = data[q]
                    p = q + 1
                    if m == 0 or m == 1 or 0xD0 <= m <= 0xD8:
                        continue
                    if m in sofs:
                        if p + 7 <= end:
                            res = ((data[p + 3] << 8) | data[p + 4], (data[p + 5] << 8) | data[p + 6])
                        break
                    if m in (0xD9, 0xDA):
                        break
                    if p + 2 > end:
                        break
                    p += (data[p] << 8) | data[p + 1]
            cache[off] = res
            return res

        done = set()
        short = False
        for arr in ent.get(273, []) + ent.get(324, []):
            if not arr or short:
                continue
            for i, off in enumerate(arr):
                if off < 0 or off + 2 > L:
                    continue
                key = (i, off)
                if key in done:
                    continue
                done.add(key)
                d = sof(off)
                if d is None or d[0] == 0 or d[1] == 0:
                    continue
                jh, jw = d
                for g in geos:
                    if g[0] == 0:
                        rps = g[1]
                        nper = -(-H // rps)
                        j = i % nper
                        y0 = j * rps
                        rows = min(rps, H - y0)
                        cols = W
                    else:
                        tw, th = g[1], g[2]
                        across = -(-W // tw)
                        down = -(-H // th)
                        nper = across * down
                        j = i % nper
                        x0 = (j % across) * tw
                        y0 = (j // across) * th
                        rows = min(th, H - y0)
                        cols = min(tw, W - x0)
                    if rows <= 0 or cols <= 0:
                        continue
                    if jh < rows or jw < cols:
                        short = True
                        break
                if short:
                    break
        if short:
            refuse("short JPEG strip/tile")

    if 4 in comps:
        L = len(data)

        def le(v, k):
            return (int(v) & ((1 << (8 * k)) - 1)).to_bytes(k, "little")

        eofb = "000000000001000000000001"

        def synth(rows, black, fo):
            if black:
                bits = "0101" + "11" * (rows - 1)
            else:
                bits = "1" * rows
            bits += eofb
            bits += "0" * ((-len(bits)) % 8)
            out = bytearray()
            for i in range(0, len(bits), 8):
                b = int(bits[i:i + 8], 2)
                if fo == 2:
                    r = 0
                    for k in range(8):
                        if (b >> k) & 1:
                            r |= 1 << (7 - k)
                    b = r
                out.append(b)
            return bytes(out)

        Ws = uniq(posv(256) + [self.size[0]])
        Hs = uniq(posv(257) + [self.size[1]])
        fos = uniq([2 if x == 2 else 1 for x in allv(266)]) or [1]
        t6s = uniq([x & 0xFFFFFFFF for x in allv(293)]) or [0]
        offarrs = uniq([v for v in ent.get(273, []) + ent.get(324, []) if v])
        cntarrs = uniq([v for v in ent.get(279, []) + ent.get(325, []) if v]) + [None]
        if tiled:
            tws = uniq(posv(322) or posv(323))
            ths = uniq(posv(323) or posv(322))
        combos = []
        for W in Ws:
            for H in Hs:
                if tiled:
                    gl = [(tw, th) for tw in tws for th in ths]
                else:
                    gl = [(min(r, H), 0) for r in uniq(posv(278))] or [(H, 0)]
                    gl = uniq(gl)
                for g in gl:
                    for fo in fos:
                        for t6 in t6s:
                            for offs in offarrs:
                                for cn in cntarrs:
                                    combos.append((W, H, g, fo, t6, offs, cn))
        if len(combos) > 64:
            refuse("ambiguous Group 4 layout")

        leak = False
        for (W, H, g, fo, t6, offs, cnts) in combos:
            if leak:
                break
            try:
                if W <= 0 or H <= 0:
                    continue
                if tiled:
                    tw, th = g
                    if tw <= 0 or th <= 0:
                        continue
                    across = (W + tw - 1) // tw
                    down = (H + th - 1) // th
                    need = across * down
                else:
                    rps = g[0]
                    if rps <= 0:
                        continue
                    need = (H + rps - 1) // rps
                if need > 4096:
                    refuse("too many Group 4 strips")
                real = []
                for i in range(need):
                    if i >= len(offs):
                        real.append(b"")
                        continue
                    o = offs[i]
                    if o < 0 or o >= L:
                        real.append(b"")
                        continue
                    c = None
                    if cnts is not None and i < len(cnts) and cnts[i] > 0:
                        c = cnts[i]
                    if c is None:
                        c = L - o
                    if c > (64 << 20):
                        c = 64 << 20
                    real.append(data[o:o + c])
                boxes = []
                if tiled:
                    Wn = 2 * across * tw
                    Hn = H
                    for r in range(down):
                        for c in range(across):
                            x = (2 * c + 1) * tw
                            y = r * th
                            boxes.append((x, y, x + min(tw, W - c * tw), y + min(th, H - y)))
                else:
                    last = H - (need - 1) * rps
                    Wn = W
                    Hn = (2 * need - 1) * rps + last
                    for k in range(need):
                        y = (2 * k + 1) * rps
                        boxes.append((0, y, W, y + min(rps, H - k * rps)))

                def mk(black):
                    chunks = []
                    if tiled:
                        s = synth(th, black, fo)
                        for r in range(down):
                            for c in range(across):
                                chunks.append(s)
                                chunks.append(real[r * across + c])
                    else:
                        s = synth(rps, black, fo)
                        for k in range(need):
                            chunks.append(s)
                            chunks.append(real[k])
                    en = [(256, 4, [Wn]), (257, 4, [Hn]), (258, 3, [1]), (259, 3, [4]),
                          (262, 3, [0]), (266, 3, [fo]), (277, 3, [1]), (293, 4, [t6])]
                    if tiled:
                        en += [(322, 4, [tw]), (323, 4, [th]), (324, 4, None),
                               (325, 4, [len(c) for c in chunks])]
                    else:
                        en += [(273, 4, None), (278, 4, [rps]),
                               (279, 4, [len(c) for c in chunks])]
                    en.sort(key=lambda e: e[0])
                    n = len(chunks)
                    base = 8 + 2 + 12 * len(en) + 4
                    arrsz = 4 * n if n > 1 else 0
                    p = base + 2 * arrsz
                    doffs = []
                    for c in chunks:
                        doffs.append(p)
                        p += len(c)
                    out = bytearray(b"II*\x00" + le(8, 4) + le(len(en), 2))
                    for tag, typ, vals in en:
                        if vals is None:
                            vals = doffs
                        arrpos = base if tag in (273, 324) else base + arrsz
                        if len(vals) == 1:
                            v = (le(vals[0], 2) + b"\x00\x00") if typ == 3 else le(vals[0], 4)
                        else:
                            v = le(arrpos, 4)
                        out += le(tag, 2) + le(typ, 2) + le(len(vals), 4) + v
                    out += le(0, 4)
                    if n > 1:
                        for v in doffs:
                            out += le(v, 4)
                        for c in chunks:
                            out += le(len(c), 4)
                    for c in chunks:
                        out += c
                    return bytes(out)

                saved = Image.MAX_IMAGE_PIXELS
                Image.MAX_IMAGE_PIXELS = None
                try:
                    res = []
                    for black in (False, True):
                        im2 = Image.open(io.BytesIO(mk(black)))
                        original(im2)
                        res.append(b"".join(im2.crop(bx).tobytes() for bx in boxes))
                finally:
                    Image.MAX_IMAGE_PIXELS = saved
                if res[0] != res[1]:
                    leak = True
            except Blocked:
                raise
            except Exception:
                pass
        if leak:
            refuse("short Group 4 strip/tile")

    return original(self)
