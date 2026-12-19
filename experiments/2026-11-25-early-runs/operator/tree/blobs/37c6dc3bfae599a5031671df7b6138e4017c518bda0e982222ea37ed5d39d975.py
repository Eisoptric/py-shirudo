def is_pem_format(key):
    if not isinstance(key, (bytes, bytearray)):
        return original(key)
    if key.count(b"BEGIN ") <= 2:
        return original(key)
    labels = (
        b"CERTIFICATE",
        b"TRUSTED CERTIFICATE",
        b"PRIVATE KEY",
        b"PUBLIC KEY",
        b"ENCRYPTED PRIVATE KEY",
        b"OPENSSH PRIVATE KEY",
        b"DSA PRIVATE KEY",
        b"RSA PRIVATE KEY",
        b"RSA PUBLIC KEY",
        b"EC PRIVATE KEY",
        b"DH PARAMETERS",
        b"NEW CERTIFICATE REQUEST",
        b"CERTIFICATE REQUEST",
        b"SSH2 PUBLIC KEY",
        b"SSH2 ENCRYPTED PRIVATE KEY",
        b"X509 CRL",
    )
    sep = (b"-", b" ")
    begin = {}
    i = key.find(b"BEGIN ")
    while i != -1:
        if i >= 5 and key[i - 1:i] in sep and key[i - 5:i - 1] == b"----":
            j = i + 6
            for lab in labels:
                if lab not in begin and key.startswith(lab, j):
                    k = j + len(lab)
                    if key[k:k + 1] in sep and key[k + 1:k + 5] == b"----":
                        k += 5
                        if key[k:k + 1] == b"\r":
                            k += 1
                        if key[k:k + 1] == b"\n":
                            begin[lab] = k + 1
        i = key.find(b"BEGIN ", i + 1)
    if not begin:
        return False
    i = key.find(b"END ")
    while i != -1:
        if (
            i >= 6
            and key[i - 1:i] in sep
            and key[i - 5:i - 1] == b"----"
            and key[i - 6:i - 5] == b"\n"
        ):
            nl = i - 6
            j = i + 4
            for lab in labels:
                p = begin.get(lab)
                if p is not None and nl >= p + 1 and key.startswith(lab, j):
                    k = j + len(lab)
                    if key[k:k + 1] in sep and key[k + 1:k + 5] == b"----":
                        return True
        i = key.find(b"END ", i + 1)
    return False
