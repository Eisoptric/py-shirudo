def _update_chunk_length(self):
    if self.chunk_left is not None:
        return original(self)
    resp = self._fp
    real = resp.fp
    line = real.readline(65537)
    if len(line) > 65536:
        self.close()
        raise Blocked("chunk size line exceeds 65536 bytes")
    try:
        n = int(line.split(b";", 1)[0], 16)
    except ValueError:
        n = None
    if n is not None:
        self.chunk_left = n
        if n == 0 and not hasattr(real, "upatch_bounded"):
            def bounded():
                return None

            def _readline(limit=-1):
                m = 65537
                if limit is not None and 0 <= limit < 65537:
                    m = limit
                out = real.readline(m)
                if len(out) > 65536:
                    raise Blocked("chunk trailer line exceeds 65536 bytes")
                return out

            def _read(*a, **k):
                return real.read(*a, **k)

            def _readinto(*a, **k):
                return real.readinto(*a, **k)

            def _close():
                return real.close()

            def _flush():
                return real.flush()

            bounded.readline = _readline
            bounded.read = _read
            bounded.readinto = _readinto
            bounded.close = _close
            bounded.flush = _flush
            bounded.upatch_bounded = True
            resp.fp = bounded
        return None

    def fake():
        return None

    def _rl(*a, **k):
        return line

    def _cl():
        return real.close()

    fake.readline = _rl
    fake.close = _cl
    resp.fp = fake
    try:
        return original(self)
    finally:
        if resp.fp is fake:
            resp.fp = real
