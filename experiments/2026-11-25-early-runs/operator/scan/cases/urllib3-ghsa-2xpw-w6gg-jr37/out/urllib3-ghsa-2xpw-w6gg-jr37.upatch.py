def _decode(self, data, decode_content, flush_decoder):
    if not decode_content:
        return original(self, data, decode_content, flush_decoder)
    try:
        dec = self._decoder
        chunked = self.chunked
    except AttributeError:
        return original(self, data, decode_content, flush_decoder)
    if not dec or chunked:
        return original(self, data, decode_content, flush_decoder)
    try:
        q = self._pys_q
    except AttributeError:
        q = None
    if q is None and not data:
        return original(self, data, decode_content, flush_decoder)
    try:
        layers = list(reversed(dec._decoders))
    except (AttributeError, TypeError):
        layers = [dec]
    n = len(layers)
    if not n:
        return original(self, data, decode_content, flush_decoder)
    try:
        blen = len(self._decoded_buffer)
    except (AttributeError, TypeError):
        blen = 0
    try:
        req = self._pys_req
    except AttributeError:
        req = None
    margin = 65536
    if data and flush_decoder:
        goal = -1
    elif data:
        est = len(data) if req is None else req
        if est < 0:
            est = len(data)
        goal = (est - blen if est > blen else 0) + margin
    else:
        est = req if req is not None else 0
        if est <= blen:
            est = blen + 1
        goal = est - blen + margin
    if q is None:
        if goal < 0:
            return original(self, data, decode_content, flush_decoder)
        if len(data) * (1040 ** n) <= goal + 131072:
            return original(self, data, decode_content, flush_decoder)
        q = [[] for _ in range(n)]
        pos = [0] * n
        self._pys_q = q
        self._pys_pos = pos
        try:
            hooked = self._pys_hooked
        except AttributeError:
            hooked = False
        if not hooked:
            self._pys_hooked = True
            try:
                prev = self._fp_read
            except AttributeError:
                prev = None
            if prev is not None:
                resp = self

                def _fp_read(amt=None):
                    resp._pys_req = amt
                    return prev(amt)

                self._fp_read = _fp_read
    else:
        pos = self._pys_pos
    if data:
        q[0].append(data)
    last = n - 1
    out = []
    total = 0
    while goal < 0 or total < goal:
        k = last
        while k >= 0 and not q[k]:
            k -= 1
        if k < 0:
            break
        lst = q[k]
        b = lst[0]
        p = pos[k]
        if goal < 0:
            s = 1048576
        elif k == last:
            s = (goal - total + 65536) // 1040
            if s < 64:
                s = 64
        else:
            s = 64
        e = p + s
        if e >= len(b):
            chunk = b[p:] if p else b
            lst.pop(0)
            pos[k] = 0
        else:
            chunk = b[p:e]
            pos[k] = e
        self._decoder = layers[k]
        try:
            piece = original(self, chunk, True, False)
        finally:
            self._decoder = dec
        if piece:
            if k == last:
                out.append(piece)
                total += len(piece)
            else:
                q[k + 1].append(piece)
    done = True
    for lst in q:
        if lst:
            done = False
            break
    if done:
        self._pys_q = None
        if flush_decoder:
            tail = original(self, b"", True, True)
            if tail:
                out.append(tail)
    if not out:
        return b""
    if len(out) == 1:
        return out[0]
    return b"".join(out)
