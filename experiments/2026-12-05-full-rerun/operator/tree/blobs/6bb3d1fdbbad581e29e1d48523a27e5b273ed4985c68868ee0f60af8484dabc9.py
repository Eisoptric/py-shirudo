def get_netrc_auth(url, raise_errors=False):
    if isinstance(url, str) and "@" in url:
        try:
            from urllib.parse import urlparse as _up
            ri = _up(url)
            netloc = ri.netloc
            old = netloc.split(":")[0]
            if "@" in netloc and "@" not in old:
                old_n = old.lower()
                real = ri.hostname or ""
                if old_n and old_n != real.lower():
                    raise Blocked("netrc host differs from request host")
        except Blocked:
            raise
        except Exception:
            pass
    return original(url, raise_errors)
