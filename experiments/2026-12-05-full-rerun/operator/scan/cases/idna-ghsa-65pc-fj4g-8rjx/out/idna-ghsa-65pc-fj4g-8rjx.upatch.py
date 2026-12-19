def check_label(label):
    s = label
    if isinstance(s, (bytes, bytearray)):
        s = s.decode('utf-8')
    n = len(s)
    if n > 63:
        raise Blocked("label too long", instead=IDNAError('Label too long'))
    chars = set(s)
    has_kdot = '・' in chars
    has_ar = False
    has_fa = False
    for c in chars:
        if '٠' <= c <= '٩':
            has_ar = True
        elif '۰' <= c <= '۹':
            has_fa = True
    if not (has_kdot or has_ar or has_fa):
        return original(label)

    check_nfc(s)
    check_hyphen_ok(s)
    check_initial_combiner(s)

    kdot_ok = False
    if has_kdot:
        for c in chars:
            if c == '・':
                continue
            if _is_script(c, 'Hiragana') or _is_script(c, 'Katakana') or _is_script(c, 'Han'):
                kdot_ok = True
                break

    classes = idnadata.codepoint_classes
    pvalid = classes['PVALID']
    contextj = classes['CONTEXTJ']
    contexto = classes['CONTEXTO']
    for (pos, cp) in enumerate(s):
        cp_value = ord(cp)
        if intranges_contain(cp_value, pvalid):
            continue
        elif intranges_contain(cp_value, contextj):
            try:
                if not valid_contextj(s, pos):
                    raise InvalidCodepointContext('Joiner %s not allowed at position %d in %r' % (
                        _unot(cp_value), pos + 1, s))
            except ValueError:
                raise IDNAError('Unknown codepoint adjacent to joiner %s at position %d in %r' % (
                    _unot(cp_value), pos + 1, s))
        elif intranges_contain(cp_value, contexto):
            if cp_value == 0x30fb:
                ok = kdot_ok
            elif 0x660 <= cp_value <= 0x669:
                ok = not has_fa
            elif 0x6f0 <= cp_value <= 0x6f9:
                ok = not has_ar
            else:
                ok = valid_contexto(s, pos)
            if not ok:
                raise InvalidCodepointContext('Codepoint %s not allowed at position %d in %r' % (
                    _unot(cp_value), pos + 1, s))
        else:
            raise InvalidCodepoint('Codepoint %s at position %d of %r not allowed' % (
                _unot(cp_value), pos + 1, s))

    check_bidi(s)
