def encode(s, strict=False, uts46=False, std3_rules=False, transitional=False):
    d = s
    if isinstance(d, (bytes, bytearray)):
        try:
            d = bytes(d).decode('ascii')
        except Exception:
            d = ''
    if isinstance(d, str) and len(d) > 63:
        import re
        import unicodedata
        t = d
        if uts46:
            ign = '­͏᠋-᠏​⁠⁤︀-️﻿\U0001bca0-\U0001bca3\U000e0100-\U000e01ef'
            if transitional:
                ign = ign + '‌‍'
            t = re.sub('[' + ign + ']', '', t)
            t = re.sub('[。．｡․﹒⒈-⒛\U0001f100]', '.', t)
            labels = t.split('.')
        elif strict:
            labels = t.split('.')
        else:
            labels = re.split('[.。．｡]', t)
        for lab in labels:
            if len(lab) <= 63:
                continue
            if lab.isascii():
                if lab[:4].lower() == 'xn--':
                    raise Blocked("overlong punycode label")
                continue
            if uts46:
                n = len(unicodedata.normalize('NFC', lab))
            else:
                if unicodedata.normalize('NFC', lab) != lab:
                    continue
                n = len(lab)
            if n > 63:
                raise Blocked("overlong unicode label")
    return original(s, strict=strict, uts46=uts46, std3_rules=std3_rules, transitional=transitional)
