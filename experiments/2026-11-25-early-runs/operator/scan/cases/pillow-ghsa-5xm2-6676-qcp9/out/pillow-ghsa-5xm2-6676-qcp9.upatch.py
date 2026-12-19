def _seek(self, frame, rewind=False):
    if frame == 0:
        disposal = self.info.get("disposal") if self.info else None
        if rewind or disposal == 1 or disposal == 2:
            w, h = self.size
            try:
                # Image._crop runs _decompression_bomb_check on the box size
                # before touching the image argument; None makes it stop there.
                self._crop(None, (0, 0, w, h))
            except AttributeError:
                pass
            except Exception:
                raise Blocked("APNG canvas exceeds decompression bomb limit")
    return original(self, frame, rewind)
