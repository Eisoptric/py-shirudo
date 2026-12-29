def _load(self, jwt):
    tok = jwt
    if isinstance(tok, str):
        try:
            tok = tok.encode("utf-8")
        except UnicodeError:
            return original(self, jwt)
    if not isinstance(tok, bytes):
        return original(self, jwt)
    try:
        signing_input, crypto_segment = tok.rsplit(b".", 1)
        header_segment, payload_segment = signing_input.split(b".", 1)
    except ValueError:
        return original(self, jwt)

    alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    def canonical(seg):
        if seg.translate(None, alpha):
            return False
        r = len(seg) % 4
        if r == 1:
            return False
        if r == 2:
            return (alpha.index(seg[-1:]) & 15) == 0
        if r == 3:
            return (alpha.index(seg[-1:]) & 3) == 0
        return True

    if not canonical(header_segment):
        raise Blocked("non-canonical header segment",
                      instance=DecodeError("Invalid header padding"))
    try:
        header = json.loads(base64url_decode(header_segment))
    except Exception:
        return original(self, jwt)
    if not isinstance(header, dict):
        return original(self, jwt)

    if header.get("b64", True) is False:
        if payload_segment:
            raise Blocked("non-empty payload with b64=false",
                          instance=DecodeError("Payload segment must be empty when 'b64' is false."))
    elif not canonical(payload_segment):
        raise Blocked("non-canonical payload segment",
                      instance=DecodeError("Invalid payload padding"))

    if not canonical(crypto_segment):
        raise Blocked("non-canonical signature segment",
                      instance=DecodeError("Invalid crypto padding"))

    return original(self, jwt)
