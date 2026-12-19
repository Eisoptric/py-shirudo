def seek(self, frame):
    will_open = False
    if self.istack != 0:
        try:
            will_open = bool(self._seek_check(frame))
        except Exception:
            will_open = False
    result = original(self, frame)
    if not will_open:
        return result
    err = None
    try:
        Image._decompression_bomb_check(self.size)
    except Exception as e:
        try:
            err = type(e)(*e.args)
        except Exception:
            err = e
    if err is not None:
        raise Blocked("spider seek frame exceeds pixel limit", instead=err)
    return result
