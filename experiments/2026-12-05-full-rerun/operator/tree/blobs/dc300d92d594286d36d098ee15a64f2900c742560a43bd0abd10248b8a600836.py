def _get_global_header(im, info):
    comment = info.get("comment") if info else None
    if not comment or len(comment) <= 4096:
        return original(im, info)
    rest = dict(info)
    del rest["comment"]
    header = original(im, rest)
    first = header[0]
    if first[3:6] != b"89a":
        header[0] = b"GIF89a" + first[6:]
    if isinstance(comment, str):
        comment = comment.encode()
    header.append(b"!" + o8(254))
    for i in range(0, len(comment), 255):
        subblock = comment[i : i + 255]
        header.append(o8(len(subblock)) + subblock)
    header.append(o8(0))
    return header