def _get_global_header(im, info):
    comment = info.get("comment") if info else None
    if not comment or not isinstance(comment, (str, bytes, bytearray)) or len(comment) <= 4096:
        return original(im, info)
    if isinstance(comment, str):
        comment = comment.encode()
    comment = bytes(comment)
    info2 = dict(info)
    del info2["comment"]
    header = original(im, info2)
    first = header[0]
    header[0] = b"GIF89a" + first[6:]
    header.append(b"!\xfe")
    n = len(comment)
    for i in range(0, n, 255):
        sub = comment[i : i + 255]
        header.append(bytes((len(sub),)) + sub)
    header.append(b"\x00")
    return header
