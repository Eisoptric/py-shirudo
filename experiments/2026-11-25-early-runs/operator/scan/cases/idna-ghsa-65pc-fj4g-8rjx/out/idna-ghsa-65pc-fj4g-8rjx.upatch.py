def check_label(label):
    s = label
    if isinstance(s, (bytes, bytearray)):
        if len(s) > 1012:
            raise Blocked("label too long")
        try:
            s = bytes(s).decode('utf-8')
        except Exception:
            return original(label)
    if isinstance(s, str):
        n = len(s)
        if n > 253:
            raise Blocked("label too long")
        if n > 63:
            for ch in s:
                o = ord(ch)
                if o == 0x30fb or o == 0x200c or 0x660 <= o <= 0x669 or 0x6f0 <= o <= 0x6f9:
                    raise Blocked("overlong label with context-scanned codepoints")
    return original(label)
