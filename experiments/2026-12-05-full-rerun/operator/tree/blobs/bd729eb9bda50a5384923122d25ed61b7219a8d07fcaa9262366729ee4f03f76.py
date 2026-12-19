def __init__(self, modes):
    n = modes.count(",") + 1
    if n > 5:
        raise Blocked(
            "too many content encodings",
            instead=DecodeError(
                "Too many content encodings in the chain: " + str(n) + " > 5"
            ),
        )
    return original(self, modes)
