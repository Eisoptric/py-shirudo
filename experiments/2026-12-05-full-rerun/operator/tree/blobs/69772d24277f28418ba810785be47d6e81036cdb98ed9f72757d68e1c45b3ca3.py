def _decode(self, data, decode_content, flush_decoder):
    try:
        stash = self._upatch_stash
    except AttributeError:
        stash = None
    try:
        self._upatch_amt
    except AttributeError:
        self._upatch_amt = None
        try:
            orig_read = self._fp_read

            def hook(amt=None):
                self._upatch_amt = amt
                return orig_read(amt)

            self._fp_read = hook
        except Exception:
            pass
    if stash is not None:
        self._upatch_stash = None
        if data or flush_decoder:
            out = stash + original(self, data, decode_content, flush_decoder)
        else:
            out = stash
    else:
        out = original(self, data, decode_content, flush_decoder)
        if flush_decoder or not decode_content or not out or not data:
            return out
    n = len(out)
    if n <= 1048576:
        return out
    amt = self._upatch_amt
    if amt is None and stash is None and data:
        try:
            fp = self._fp
            pos = fp.tell()
            with fp.getbuffer() as b:
                size = b.nbytes
            if pos < size:
                amt = len(data)
        except Exception:
            pass
        if amt is None:
            if n > 64 * len(data):
                self._upatch_stash = out
                return b""
            return out
    if amt is None:
        return out
    if n > 1048576 and n > 64 * amt:
        raise Blocked("decompressed chunk far exceeds requested amount (decompression bomb)")
    return out
