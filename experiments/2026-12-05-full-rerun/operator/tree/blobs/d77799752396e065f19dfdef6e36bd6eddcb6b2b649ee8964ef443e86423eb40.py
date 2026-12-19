def fetch_data(self):
    cache = self.jwk_set_cache
    if cache is None:
        return original(self)
    saved = cache.jwk_set_with_timestamp
    try:
        data = original(self)
    except Exception as e:
        cache.jwk_set_with_timestamp = saved
        if saved is not None:
            raise Blocked("JWKS fetch failed; cached keys preserved", instead=e)
        raise
    ok = isinstance(data, dict)
    if ok:
        try:
            PyJWKSet.from_dict(data)
        except Exception:
            ok = False
    if not ok and saved is not None:
        cache.jwk_set_with_timestamp = saved
    return data
