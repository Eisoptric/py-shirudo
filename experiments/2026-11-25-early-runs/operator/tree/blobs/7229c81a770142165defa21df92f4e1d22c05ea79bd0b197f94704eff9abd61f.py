def decode(self, buffer):
    fd = self.fd
    xs = self.state.xsize
    dest = xs * self.state.ysize
    if fd is None or xs <= 0 or dest <= 0:
        return original(self, buffer)
    rle4 = self.args[1]
    start = fd.tell()
    try:
        n = 0
        x = 0
        while n < dest:
            pixels = fd.read(1)
            byte = fd.read(1)
            if not pixels or not byte:
                break
            num = pixels[0]
            b = byte[0]
            if num:
                if x + num > xs:
                    num = max(0, xs - x)
                n += num
                x += num
            elif b == 0:
                r = n % xs
                if r:
                    n += xs - r
                x = 0
            elif b == 1:
                break
            elif b == 2:
                first = fd.read(2)
                if len(first) < 2:
                    break
                second = fd.read(2)
                if len(second) < 2:
                    break
                new = n + second[0] + second[1] * xs
                if new - dest > 1024:
                    raise Blocked("RLE delta escape beyond image bounds")
                n = new
                x = n % xs
            else:
                if rle4:
                    bc = b // 2
                    br = fd.read(bc)
                    n += 2 * len(br)
                else:
                    bc = b
                    br = fd.read(bc)
                    n += len(br)
                if len(br) < bc:
                    break
                x += b
                if fd.tell() % 2 != 0:
                    fd.seek(1, 1)
    finally:
        fd.seek(start)
    return original(self, buffer)
