def _load(self, jwt):
    import base64
    import json

    if isinstance(jwt, str):
        try:
            raw = jwt.encode("utf-8")
        except UnicodeError:
            return original(self, jwt)
    elif isinstance(jwt, bytes):
        raw = jwt
    else:
        return original(self, jwt)

    try:
        signing_input, crypto_segment = raw.rsplit(b".", 1)
        header_segment, payload_segment = signing_input.split(b".", 1)
    except ValueError:
        return original(self, jwt)

    dotted = b"." in payload_segment
    detached = False
    try:
        hs = header_segment
        rem = len(hs) % 4
        if rem > 0:
            hs = hs + b"=" * (4 - rem)
        header = json.loads(base64.urlsafe_b64decode(hs))
        if isinstance(header, dict) and header.get("b64", True) is False:
            detached = True
    except Exception:
        detached = False

    if detached and payload_segment:
        if dotted:
            res = original(self, header_segment + b".." + crypto_segment)
            return (res[0], signing_input, res[2], res[3])
        raise Blocked("payload segment must be empty when b64 is false")

    result = original(self, jwt)

    if dotted:
        return result

    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    def canonical(seg):
        if seg.translate(None, alphabet):
            return False
        r = len(seg) % 4
        if r == 1:
            return False
        if r == 0:
            return True
        v = alphabet.index(seg[-1:])
        if r == 2:
            return v % 16 == 0
        return v % 4 == 0

    if not canonical(header_segment):
        raise Blocked("non-canonical base64url header segment")
    if not detached and not canonical(payload_segment):
        raise Blocked("non-canonical base64url payload segment")
    if not canonical(crypto_segment):
        raise Blocked("non-canonical base64url signature segment")
    return result
