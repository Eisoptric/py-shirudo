def drain_conn(self):
    if self._has_decoded_content:
        return original(self)
    try:
        self.read(decode_content=False)
    except Exception:
        return original(self)
    return None
