def load(self):
    if self.tile:
        limit = Image.MAX_IMAGE_PIXELS
        if limit is not None:
            w, h = self.size
            pixels = w * h
            if pixels > 2 * limit:
                msg = (
                    f"Image size ({pixels} pixels) exceeds limit of {2 * limit} "
                    "pixels, could be decompression bomb DOS attack."
                )
                raise Blocked(
                    "decompression bomb frame after seek",
                    instead=Image.DecompressionBombError(msg),
                )
    return original(self)
