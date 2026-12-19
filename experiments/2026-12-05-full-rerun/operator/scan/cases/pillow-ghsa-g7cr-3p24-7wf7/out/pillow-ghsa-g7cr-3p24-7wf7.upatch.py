def _save(im, fp, filename):
    info = im.encoderinfo
    comment = info.get("comment", im.info.get("comment"))
    if comment:
        if isinstance(comment, str):
            clen = len(comment.encode("utf-8", "surrogatepass"))
        else:
            try:
                clen = len(comment)
            except TypeError:
                clen = 0
        if clen > 65533:
            raise Blocked("comment too long", instead=ValueError("Comment is too long"))
        if clen > 0:
            try:
                extra = info.get("extra", b"") or b""
                xlen = len(extra)
                icc = info.get("icc_profile")
                if icc:
                    L = len(icc)
                    n = (L + 65518) // 65519
                    xlen += L + 18 * n
                exif = info.get("exif", b"") or b""
                if not isinstance(exif, (bytes, bytearray, str)):
                    exif = exif.tobytes()
                elen = len(exif)
                w, h = im.size
                progressive = info.get("progressive", False) or info.get("progression", False)
                optimize = info.get("optimize", False)
                q = info.get("quality", -1)
                if not isinstance(q, int):
                    q = -1
                if optimize or progressive:
                    if im.mode == "CMYK":
                        bs = 4 * w * h
                    elif q >= 95 or q == -1:
                        bs = 2 * w * h
                    else:
                        bs = w * h
                    if elen:
                        bs += elen + 5
                    if xlen:
                        bs += xlen + 1
                else:
                    bs = max(elen + 5, xlen + 1)
                B = max(65536, bs, w * 4)
                adobe = im.mode == "CMYK" or (im.mode == "RGB" and info.get("keep_rgb", False))
                dpi = info.get("dpi", (0, 0))
                try:
                    hasdpi = round(dpi[0]) > 0 and round(dpi[1]) > 0
                except Exception:
                    hasdpi = False
                if adobe:
                    H = 36 if hasdpi else 18
                else:
                    H = 20
                if xlen > 0:
                    pos = H
                    if elen:
                        if pos + elen + 5 > B:
                            pos = 0
                        pos += elen + 4
                    if (pos + xlen) % B == 0:
                        raise Blocked("JPEG comment after exact-fit metadata overflows encoder buffer")
            except Blocked:
                raise
            except Exception:
                pass
    return original(im, fp, filename)
