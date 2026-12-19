def do_xmlattr(eval_ctx, d, autospace=True):
    bad = " \t\n\r\x0b\x0c/>="
    for key, value in d.items():
        if value is None:
            continue
        k = key if isinstance(key, str) else str(key)
        for ch in bad:
            if ch in k:
                raise Blocked("invalid character in attribute name")
    return original(eval_ctx, d, autospace)
