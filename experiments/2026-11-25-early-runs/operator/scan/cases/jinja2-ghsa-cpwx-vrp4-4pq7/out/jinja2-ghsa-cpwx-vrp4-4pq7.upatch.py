def do_attr(environment, obj, name):
    if environment.sandboxed and isinstance(obj, str):
        try:
            n = str(name)
        except Exception:
            n = None
        if n == "format" or n == "format_map":
            value = original(environment, obj, name)
            if not callable(value):
                return value
            if not hasattr(environment, "format_string"):
                raise Blocked("str format method via attr filter")
            env = environment
            s = obj
            fn = value

            def sandboxed_format(*args, **kwargs):
                return env.format_string(s, args, kwargs, fn)

            return sandboxed_format
    return original(environment, obj, name)
