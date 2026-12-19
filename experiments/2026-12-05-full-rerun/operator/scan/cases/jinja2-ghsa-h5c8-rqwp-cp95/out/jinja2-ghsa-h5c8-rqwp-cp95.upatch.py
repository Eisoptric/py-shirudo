def do_xmlattr(eval_ctx, d, autospace=True):
    bad = " \t\n\r\x0b\x0c/>="
    for key, value in d.items():
        if value is None or isinstance(value, Undefined):
            continue
        k = key if isinstance(key, str) else str(key)
        for ch in k:
            if ch in bad:
                raise Blocked(
                    "invalid character in attribute name",
                    instead=ValueError(f"Invalid character in attribute name: {k!r}"),
                )
    return original(eval_ctx, d, autospace)
