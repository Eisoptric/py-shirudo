def load(self, dpi=None):
    if dpi is not None:
        vals = dpi if isinstance(dpi, tuple) else (dpi,)
        for v in vals:
            try:
                neg = v < 0
            except Exception:
                neg = False
            if neg:
                raise Blocked("negative dpi")
        if self._inch is not None and not isinstance(dpi, tuple):
            try:
                x0, y0, x1, y1 = self.info["wmf_bbox"]
                w = int((x1 - x0) * dpi // self._inch)
                h = int((y1 - y0) * dpi // self._inch)
                big = w * h > 2 * 89478485
            except Exception:
                big = False
            if big:
                raise Blocked("image too large for dpi")
    return original(self, dpi=dpi)
