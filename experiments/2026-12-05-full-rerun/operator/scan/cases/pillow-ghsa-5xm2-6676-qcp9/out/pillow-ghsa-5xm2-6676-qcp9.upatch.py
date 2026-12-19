def _seek(self, frame, rewind=False):
    if frame == 0:
        info = self.png.im_info if rewind else self.info
        op = info.get("disposal") if info else None
        if op == Disposal.OP_BACKGROUND or op == Disposal.OP_PREVIOUS:
            limit = Image.MAX_IMAGE_PIXELS
            if limit:
                w, h = self.size
                pixels = int(w) * int(h)
                if pixels > 2 * limit:
                    msg = (
                        f"Image size ({pixels} pixels) exceeds limit of "
                        f"{2 * limit} pixels, could be decompression bomb DOS attack."
                    )
                    raise Blocked(
                        "APNG background disposal canvas exceeds bomb limit",
                        instead=Image.DecompressionBombError(msg),
                    )
    return original(self, frame, rewind)
