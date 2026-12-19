def __init__(self, modes):
    if isinstance(modes, str) and modes.count(",") >= 5:
        raise Blocked("too many content encodings in the chain")
    return original(self, modes)
