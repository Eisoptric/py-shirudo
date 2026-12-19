def decode_complete(self, jwt, key="", algorithms=None, options=None, detached_payload=None, **kwargs):
    out = original(self, jwt, key, algorithms, options, detached_payload=detached_payload, **kwargs)
    header = out.get("header") if isinstance(out, dict) else None
    if isinstance(header, dict) and "crit" in header:
        crit = header["crit"]
        if not isinstance(crit, list) or len(crit) == 0:
            raise Blocked("invalid crit header")
        for ext in crit:
            if not isinstance(ext, str):
                raise Blocked("invalid crit header value")
            if ext != "b64":
                raise Blocked("unsupported critical extension")
            if ext not in header:
                raise Blocked("critical extension missing from header")
    return out
