def _seek(self, frame, update_image=True):
    real = self._fp
    try:
        if frame == 0:
            start = self._GifImageFile__rewind
            skip = False
        elif frame == self._GifImageFile__frame + 1 and self._GifImageFile__offset:
            start = self._GifImageFile__offset
            skip = True
        else:
            return original(self, frame, update_image)
        saved = real.tell()
    except Exception:
        return original(self, frame, update_image)
    read = real.read

    def data():
        s = read(1)
        if s and s[0]:
            return read(s[0])
        return None

    runs = []
    exts = []
    nblocks = 0
    try:
        real.seek(start)
        if skip:
            while data():
                pass
        run_a = None
        p = start
        while True:
            p = real.tell()
            s = read(1)
            if not s or s == b";" or s == b",":
                break
            if s != b"!":
                continue
            lab = read(1)
            if not lab:
                break
            lab = lab[0]
            block = data()
            if lab == 254:
                parts = []
                while block:
                    parts.append(block)
                    block = data()
                exts.append(parts)
                nblocks += len(parts)
                if run_a is None:
                    run_a = p
                continue
            semantic = False
            if lab == 249:
                if block is None or len(block) < 3 or (block[0] & 1 and len(block) < 4):
                    break
                semantic = True
            elif lab == 255 and frame == 0:
                if block is None:
                    break
                if block[:11] == b"NETSCAPE2.0":
                    if data() is None:
                        break
                semantic = True
            if semantic and run_a is not None:
                runs.append((run_a, p))
                run_a = None
            while data():
                pass
        if run_a is not None:
            runs.append((run_a, p))
        if not exts or (len(exts) == 1 and nblocks <= 1) or not runs:
            return original(self, frame, update_image)
        r0 = runs[0][0]
        r1 = runs[-1][1]
        real.seek(r0)
        buf = bytearray(real.read(r1 - r0))
        if len(buf) != r1 - r0:
            return original(self, frame, update_image)
    finally:
        try:
            real.seek(saved)
        except Exception:
            pass

    for a, b in runs:
        L = b - a
        o = a - r0
        if L < 5:
            buf[o:o + L] = bytes(L)
        else:
            buf[o] = 0x21
            buf[o + 1] = 1
            i = o + 2
            F = L - 3
            while F > 0:
                n = 256 if F > 256 else F
                if F - n == 1:
                    n -= 1
                buf[i] = n - 1
                buf[i + 1:i + n] = bytes(n - 1)
                i += n
                F -= n
            buf[i] = 0
    modb = bytes(buf)
    comment = b"\n".join([b"".join(x) for x in exts])

    st = [saved]

    def rd(n=-1):
        q = st[0]
        if n is not None and n >= 0 and r0 <= q and q + n <= r1:
            d = modb[q - r0:q - r0 + n]
            st[0] = q + len(d)
            return d
        real.seek(q)
        d = real.read(n)
        e = q + len(d)
        if q < r1 and e > r0:
            a = q if q > r0 else r0
            b = e if e < r1 else r1
            d = d[:a - q] + modb[a - r0:b - r0] + d[b - q:]
        st[0] = e
        return d

    def sk(off, whence=0):
        if whence == 0:
            st[0] = off
        elif whence == 1:
            st[0] = st[0] + off
        else:
            real.seek(off, whence)
            st[0] = real.tell()
        return st[0]

    def tl():
        return st[0]

    def fake():
        return None

    fake.read = rd
    fake.seek = sk
    fake.tell = tl

    self._fp = fake
    try:
        result = original(self, frame, update_image)
    finally:
        self._fp = real
        if self.fp is fake:
            self.fp = real
        try:
            real.seek(st[0])
        except Exception:
            pass
    if update_image and comment:
        self.info["comment"] = comment
    return result
