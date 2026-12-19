def draft(self, mode, size):
    if not size or len(self.tile) != 1 or self.decoderconfig:
        return original(self, mode, size)
    try:
        scale = min(self.size[0] // size[0], self.size[1] // size[1])
    except Exception:
        return original(self, mode, size)
    if scale < 2:
        return original(self, mode, size)
    fp = self.fp
    lossless = False
    try:
        pos = fp.tell()
    except Exception:
        pos = None
    try:
        fp.seek(0)
        fp.read(2)
        while True:
            b = fp.read(1)
            if not b:
                break
            if b[0] != 0xFF:
                continue
            m = fp.read(1)
            while m and m[0] == 0xFF:
                m = fp.read(1)
            if not m:
                break
            m = m[0]
            if m == 0x00 or m == 0x01 or m == 0xD8 or 0xD0 <= m <= 0xD7:
                continue
            if m == 0xDA or m == 0xD9:
                break
            if m in (0xC3, 0xC7, 0xCB, 0xCF):
                lossless = True
                break
            ln = fp.read(2)
            if len(ln) < 2:
                break
            n = (ln[0] << 8) | ln[1]
            if n < 2:
                break
            fp.seek(n - 2, 1)
    except Blocked:
        raise
    except Exception:
        pass
    finally:
        if pos is not None:
            try:
                fp.seek(pos)
            except Exception:
                pass
    if lossless:
        raise Blocked("scaled draft of lossless JPEG")
    return original(self, mode, size)
