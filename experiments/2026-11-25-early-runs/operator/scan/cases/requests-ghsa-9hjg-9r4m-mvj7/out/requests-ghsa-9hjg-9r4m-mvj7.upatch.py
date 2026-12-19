def get_netrc_auth(url, raise_errors=False):
    if not isinstance(url, (str, bytes)):
        return original(url, raise_errors)
    from urllib.parse import urlparse
    try:
        ri = urlparse(url)
        netloc = ri.netloc
        real = ri.hostname
        scheme = ri.scheme
    except Exception:
        return original(url, raise_errors)
    if isinstance(netloc, bytes):
        colon, at = b":", b"@"
    else:
        colon, at = ":", "@"
    if at not in netloc:
        return original(url, raise_errors)
    legacy = netloc.split(colon)[0]
    if real is None:
        real = netloc[:0]
    if legacy.lower() == real.lower():
        return original(url, raise_errors)
    res = original(url, raise_errors)
    if res is None:
        return res
    if real and colon not in real:
        if not scheme:
            scheme = "http" if colon == ":" else b"http"
        if colon == ":":
            probe = scheme + "://" + real + "/"
        else:
            probe = scheme + b"://" + real + b"/"
        expected = original(probe, raise_errors)
        if expected is not None and tuple(expected) == tuple(res):
            return res
    raise Blocked("netrc credentials for a host other than the URL host")
