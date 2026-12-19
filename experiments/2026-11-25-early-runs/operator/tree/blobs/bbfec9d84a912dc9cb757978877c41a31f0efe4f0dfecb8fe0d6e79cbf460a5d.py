def _save(im, fp, filename):
    if im.mode == "1":
        info = im.encoderinfo
        if "rle" in info:
            rle = info["rle"]
        else:
            rle = info.get("compression", im.info.get("compression")) == "tga_rle"
        if rle:
            raise Blocked("mode 1 TGA RLE encoding reads past row buffer")
    return original(im, fp, filename)
