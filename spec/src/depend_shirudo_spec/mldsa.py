"""ML-DSA-87 signature verification (FIPS 204), standard library only.

Verification only. It handles nothing secret, so running in plain Python
with data-dependent timing is not a concern here; signing is left to
OpenSSL on the operator's side.

Function names follow the algorithms of FIPS 204.
"""

import hashlib

Q = 8380417
D = 13
TAU = 60
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
K, L = 8, 7
BETA = 120          # tau * eta, eta = 2
OMEGA = 75
CTILDE_BYTES = 64   # lambda / 4, lambda = 256

PUBLIC_KEY_BYTES = 32 + K * 320             # 2592
SIGNATURE_BYTES = CTILDE_BYTES + L * 640 + OMEGA + K   # 4627

_ZETA = 1753
_INV_256 = 8347681  # 256^-1 mod q


def _bitrev8(n):
    return int(f"{n:08b}"[::-1], 2)


_ZETAS = [pow(_ZETA, _bitrev8(i), Q) for i in range(256)]


def _ntt(w):
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        for start in range(0, 256, 2 * length):
            m += 1
            z = _ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        length //= 2
    return w


def _ntt_inverse(w):
    w = list(w)
    m, length = 256, 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            m -= 1
            z = -_ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = z * (t - w[j + length]) % Q
        length *= 2
    return [x * _INV_256 % Q for x in w]


def _unpack(data, bits):
    """Little-endian bit unpacking of 256 fixed-width values."""
    n = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(n >> (bits * i)) & mask for i in range(256)]


def _rej_ntt_poly(seed):
    stream = hashlib.shake_128(seed).digest(840 * 2)  # 256 coefficients need ~770 bytes
    out, pos = [], 0
    while len(out) < 256:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(len(stream) * 2)
        z = stream[pos] | (stream[pos + 1] << 8) | ((stream[pos + 2] & 0x7F) << 16)
        pos += 3
        if z < Q:
            out.append(z)
    return out


def _expand_a(rho):
    return [
        [_rej_ntt_poly(rho + bytes([s, r])) for s in range(L)]
        for r in range(K)
    ]


def _sample_in_ball(ctilde):
    stream = hashlib.shake_256(ctilde).digest(8 + 1024)
    signs = int.from_bytes(stream[:8], "little")
    c = [0] * 256
    pos = 8
    for i in range(256 - TAU, 256):
        while True:
            if pos >= len(stream):
                stream = hashlib.shake_256(ctilde).digest(len(stream) * 2)
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = Q - 1 if (signs >> (i + TAU - 256)) & 1 else 1
    return c


def _hint_bit_unpack(y):
    h = [[0] * 256 for _ in range(K)]
    index = 0
    for i in range(K):
        end = y[OMEGA + i]
        if end < index or end > OMEGA:
            return None
        first = index
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    if any(y[index:OMEGA]):
        return None
    return h


def _use_hint(hint, r):
    r0 = r % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r - r0 == Q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (r - r0) // (2 * GAMMA2)
    if hint:
        return (r1 + 1) % 16 if r0 > 0 else (r1 - 1) % 16
    return r1


def _verify_internal(public_key, message, signature):
    rho = public_key[:32]
    t1 = [_unpack(public_key[32 + 320 * i: 352 + 320 * i], 10) for i in range(K)]

    ctilde = signature[:CTILDE_BYTES]
    z = []
    for i in range(L):
        chunk = signature[CTILDE_BYTES + 640 * i: CTILDE_BYTES + 640 * (i + 1)]
        z.append([GAMMA1 - v for v in _unpack(chunk, 20)])
    h = _hint_bit_unpack(signature[CTILDE_BYTES + 640 * L:])
    if h is None:
        return False
    if any(abs(c) >= GAMMA1 - BETA for poly in z for c in poly):
        return False

    a_hat = _expand_a(rho)
    tr = hashlib.shake_256(public_key).digest(64)
    mu = hashlib.shake_256(tr + message).digest(64)
    c_hat = _ntt(_sample_in_ball(ctilde))
    z_hat = [_ntt([c % Q for c in poly]) for poly in z]

    w1_bytes = bytearray()
    for i in range(K):
        t1_hat = _ntt([c << D for c in t1[i]])
        acc = [0] * 256
        for s in range(L):
            row, zs = a_hat[i][s], z_hat[s]
            for j in range(256):
                acc[j] += row[j] * zs[j]
        w_approx = _ntt_inverse([(acc[j] - c_hat[j] * t1_hat[j]) % Q for j in range(256)])
        w1 = [_use_hint(h[i][j], w_approx[j]) for j in range(256)]
        w1_bytes += bytes(w1[j] | (w1[j + 1] << 4) for j in range(0, 256, 2))

    expect = hashlib.shake_256(mu + bytes(w1_bytes)).digest(CTILDE_BYTES)
    return expect == ctilde


def verify(public_key, message, signature, context=b""):
    """True when ``signature`` is a valid ML-DSA-87 signature of ``message``
    under ``public_key`` (raw 2592-byte encoding) and ``context``."""
    if len(public_key) != PUBLIC_KEY_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    if len(context) > 255:
        return False
    try:
        framed = bytes([0, len(context)]) + context + message
        return _verify_internal(bytes(public_key), framed, bytes(signature))
    except Exception:
        return False
