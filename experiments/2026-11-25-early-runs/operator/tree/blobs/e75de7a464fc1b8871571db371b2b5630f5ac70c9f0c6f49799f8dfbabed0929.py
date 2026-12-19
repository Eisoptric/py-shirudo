def _decode_payload(self, decoded):
    try:
        return original(self, decoded)
    except RecursionError:
        raise Blocked("payload JSON nested too deeply")
