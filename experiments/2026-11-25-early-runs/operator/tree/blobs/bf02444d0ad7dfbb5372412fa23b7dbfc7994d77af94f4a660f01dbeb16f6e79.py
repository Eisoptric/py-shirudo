def _load_libtiff(self):
    tags = self.tag_v2
    comp = tags.get(259) if tags is not None else None
    if isinstance(comp, (tuple, list)):
        comp = comp[0] if comp else None
    if comp == 7:
        def _one(v, d):
            if isinstance(v, (tuple, list)):
                return v[0] if v else d
            return d if v is None else v

        def _many(v):
            if v is None:
                return ()
            if isinstance(v, (tuple, list)):
                return tuple(v)
            return (v,)

        W = int(_one(tags.get(256), 0))
        H = int(_one(tags.get(257), 0))
        planar = int(_one(tags.get(284), 1))
        photo = int(_one(tags.get(262), 1))
        tiled = 322 in tags and 323 in tags and 324 in tags
        if tiled:
            offs = _many(tags.get(324))
            cnts = _many(tags.get(325))
            tw = int(_one(tags.get(322), 0))
            tl = int(_one(tags.get(323), 0))
            tx = (W + tw - 1) // tw if tw > 0 else 0
            ty = (H + tl - 1) // tl if tl > 0 else 0
            per_plane = tx * ty
        else:
            offs = _many(tags.get(273))
            cnts = _many(tags.get(279))
            rps = int(_one(tags.get(278), H))
            if rps <= 0 or rps > H:
                rps = H
            per_plane = (H + rps - 1) // rps if rps > 0 else 0

        fp = self.fp
        whole = None
        pos = None
        if hasattr(fp, "getvalue"):
            try:
                whole = fp.getvalue()
            except Exception:
                whole = None
        if whole is None and fp is not None:
            try:
                pos = fp.tell()
            except Exception:
                pos = None
        try:
            n = min(len(offs), len(cnts))
            for i in range(n):
                try:
                    off = int(offs[i])
                    cnt = int(cnts[i])
                except Exception:
                    continue
                if cnt <= 0 or off < 0:
                    continue
                if whole is not None:
                    data = whole[off:off + cnt]
                else:
                    if pos is None:
                        break
                    try:
                        fp.seek(off)
                        data = fp.read(cnt)
                    except Exception:
                        break
                # expected segment size
                pidx = i % per_plane if per_plane > 0 else 0
                plane = i // per_plane if per_plane > 0 else 0
                if planar == 2 and plane > 0 and photo == 6:
                    continue
                if tiled:
                    ew, eh = tw, tl
                else:
                    ew = W
                    eh = min(rps, H - pidx * rps)
                if eh <= 0 or ew <= 0:
                    continue
                L = len(data)
                if L < 4 or data[0] != 0xFF or data[1] != 0xD8:
                    continue
                j = 2
                sof = None
                while j + 1 < L:
                    if data[j] != 0xFF:
                        break
                    while j < L and data[j] == 0xFF:
                        j += 1
                    if j >= L:
                        break
                    m = data[j]
                    j += 1
                    if m == 0x01 or 0xD0 <= m <= 0xD7:
                        continue
                    if m == 0xD9 or m == 0xDA:
                        break
                    if j + 2 > L:
                        break
                    seglen = (data[j] << 8) | data[j + 1]
                    if 0xC0 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC):
                        if j + 7 <= L:
                            sof = ((data[j + 3] << 8) | data[j + 4],
                                   (data[j + 5] << 8) | data[j + 6])
                        break
                    if seglen < 2:
                        break
                    j += seglen
                if sof is None:
                    continue
                jh, jw = sof
                if jh == 0 or jh < eh or jw < ew:
                    raise Blocked("JPEG strip/tile smaller than declared segment")
        finally:
            if whole is None and pos is not None:
                try:
                    fp.seek(pos)
                except Exception:
                    pass
    return original(self)
