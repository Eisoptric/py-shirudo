def load(self, fp):
    start = fp.tell()
    try:
        fp.seek(0, 2)
        file_size = fp.tell()
        fp.seek(start)
        big = self._bigtiff
        head = fp.read(8 if big else 2)
        over = False
        if len(head) == (8 if big else 2):
            (tag_count,) = self._unpack("Q" if big else "H", head)
            esize = 20 if big else 12
            inline = 8 if big else 4
            dispatch = self._load_dispatch
            total = 0
            for i in range(tag_count):
                ent = fp.read(esize)
                if len(ent) != esize:
                    break
                tag, typ, count, data = self._unpack("HHQ8s" if big else "HHL4s", ent)
                d = dispatch.get(typ)
                if d is None:
                    continue
                size = count * d[0]
                if size > inline:
                    (offset,) = self._unpack("Q" if big else "L", data)
                    if offset >= 2**63:
                        continue
                    total += size
                    if total > file_size:
                        over = True
                        break
    finally:
        fp.seek(start)
    if over:
        raise Blocked("IFD tag data larger than stream")
    return original(self, fp)
