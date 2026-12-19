def draft(self, mode, size):
    try:
        need = (size and len(self.tile) == 1 and not self.decoderconfig
                and min(self.size[0] // size[0], self.size[1] // size[1]) >= 2)
    except Exception:
        need = False
    if need:
        lossless = False
        fp = self.fp
        try:
            pos = fp.tell()
        except Exception:
            pos = None
        if pos is not None:
            try:
                off = self.tile[0][2] or 0
                fp.seek(off)
                data = fp.read(2)
                if data == b"\xff\xd8":
                    n = 0
                    while n < 512:
                        n += 1
                        b = fp.read(1)
                        if not b:
                            break
                        if b[0] != 0xFF:
                            continue
                        m = fp.read(1)
                        while m == b"\xff":
                            m = fp.read(1)
                        if not m:
                            break
                        c = m[0]
                        if c == 0x00 or c == 0x01 or 0xD0 <= c <= 0xD7:
                            continue
                        if c == 0xD9 or c == 0xDA:
                            break
                        if 0xC0 <= c <= 0xCF and c not in (0xC4, 0xC8, 0xCC):
                            if c in (0xC3, 0xC7, 0xCB, 0xCF):
                                lossless = True
                            break
                        ln = fp.read(2)
                        if len(ln) < 2:
                            break
                        L = (ln[0] << 8) | ln[1]
                        if L < 2:
                            break
                        fp.seek(L - 2, 1)
            except Exception:
                pass
            finally:
                try:
                    fp.seek(pos)
                except Exception:
                    pass
        if lossless:
            raise Blocked("scaled draft of lossless JPEG")
    return original(self, mode, size)
