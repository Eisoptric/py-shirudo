def from_jwk(jwk):
    key = original(jwk)
    if key is not None and len(key) == 0:
        raise Blocked("HMAC key must not be empty")
    return key
