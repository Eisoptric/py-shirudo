def _seek(self, frame, update_image=True):
    limit = 2500000000
    cost = 0
    try:
        fp = self._fp
        saved = fp.tell()
        skip = False
        if frame == 0:
            start = self._GifImageFile__rewind
        else:
            start = self._GifImageFile__offset
            if start:
                skip = True
            else:
                start = saved
        try:
            fp.seek(start)
            st = [b"", 0]

            def rd():
                b = st[0]
                p = st[1]
                if p >= len(b):
                    b = fp.read(65536)
                    st[0] = b
                    st[1] = 0
                    if not b:
                        return -1
                    p = 0
                st[1] = p + 1
                return b[p]

            def skp():
                n = rd()
                if n <= 0:
                    return 0
                b = st[0]
                end = st[1] + n
                if end <= len(b):
                    st[1] = end
                else:
                    fp.seek(end - len(b), 1)
                    st[0] = b""
                    st[1] = 0
                return n

            if skip:
                while skp():
                    pass
            total = -1
            c = rd()
            while cost <= limit:
                if c < 0 or c == 0x3B or c == 0x2C:
                    break
                if c == 0x21:
                    label = rd()
                    if label < 0:
                        break
                    if label == 254:
                        ln = 0
                        m = skp()
                        while m and cost <= limit:
                            cost += ln + m + 256
                            ln += m
                            m = skp()
                        if total >= 0:
                            cost += total + 2 * ln + 256
                            total += 1 + ln
                        else:
                            total = ln
                    else:
                        while skp():
                            pass
                c = rd()
        finally:
            fp.seek(saved)
    except Exception:
        if cost <= limit:
            cost = 0
    if cost > limit:
        raise Blocked("GIF comment data would cause quadratic concatenation")
    return original(self, frame, update_image)
