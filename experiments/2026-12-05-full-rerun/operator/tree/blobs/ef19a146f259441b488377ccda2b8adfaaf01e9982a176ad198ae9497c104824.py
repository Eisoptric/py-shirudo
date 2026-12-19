def load(self, dpi=None):
    if dpi is not None:
        vals = dpi if isinstance(dpi, (tuple, list)) else (dpi,)
        for v in vals:
            if isinstance(v, (int, float)) and v < 0:
                raise Blocked("negative dpi", instead=ValueError("DPI must be non-negative"))
        inch = self._inch
        if inch is not None and isinstance(dpi, (int, float)) and inch:
            x0, y0, x1, y1 = self.info["wmf_bbox"]
            size = ((x1 - x0) * dpi // inch, (y1 - y0) * dpi // inch)
            try:
                Image._decompression_bomb_check(size)
            except Image.DecompressionBombError as e:
                raise Blocked("decompression bomb size", instead=e)
    return original(self, dpi=dpi)
