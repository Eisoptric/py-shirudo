def _save(im, fp, filename, save_all=False):
    if save_all:
        ims = [im]
        try:
            extra = im.encoderinfo.get("append_images", None)
            if extra:
                ims.extend(list(extra))
        except Exception:
            pass
        total = 0
        for one in ims:
            try:
                n = int(one.n_frames)
            except Exception:
                n = 1
            if n < 1:
                n = 1
            per = 3
            try:
                if one.mode == "P" and "transparency" in one.info:
                    per = 4
            except Exception:
                pass
            total += n * per
            if total > 1200:
                raise Blocked("PDF save_all frame count too large (quadratic id allocation)")
    return original(im, fp, filename, save_all=save_all)
