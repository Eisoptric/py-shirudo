def do_attr(environment, obj, name):
    raw = original(environment, obj, name)
    if not (isinstance(obj, str) and isinstance(name, str) and name in ("format", "format_map")):
        return raw
    if not environment.sandboxed or not callable(raw):
        return raw
    is_map = name == "format_map"
    runtime_err = FilterArgumentError.mro()[1]

    def safe_format(*args, **kwargs):
        if is_map and (len(args) != 1 or kwargs):
            return raw(*args, **kwargs)
        try:
            return environment.format_string(obj, args, kwargs, raw)
        except runtime_err as e:
            raise Blocked("unsafe format string via attr filter", instead=e)

    return safe_format
