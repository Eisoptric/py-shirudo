def _decode_payload(self, decoded):
    try:
        return original(self, decoded)
    except RecursionError as e:
        raise Blocked(
            "deeply nested JSON payload",
            instead=DecodeError(f"Invalid payload string: {e}"),
        )
