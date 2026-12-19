def extract_zipped_paths(path):
    import posixpath
    try:
        if posixpath.exists(path):
            return original(path)
    except (TypeError, ValueError):
        return original(path)
    if not isinstance(path, str):
        return original(path)
    os_ = posixpath.os
    mods = os_.sys.modules
    base = posixpath.basename(path)
    env = os_.environ
    dirs = []
    tf = mods.get("tempfile")
    if tf is not None:
        try:
            dirs.append(tf.gettempdir())
        except Exception:
            pass
    for k in ("TMPDIR", "TEMP", "TMP"):
        v = env.get(k)
        if v:
            dirs.append(v)
    dirs.extend(("/tmp", "/var/tmp", "/usr/tmp"))
    try:
        dirs.append(os_.getcwd())
    except OSError:
        pass
    seen = {}
    for d in dirs:
        try:
            c = posixpath.normpath(posixpath.abspath(posixpath.join(d, base)))
            if c not in seen:
                seen[c] = posixpath.lexists(c)
        except (OSError, ValueError, TypeError):
            pass
    result = original(path)
    if not (isinstance(result, str) and result != path):
        return result
    try:
        key = posixpath.normpath(posixpath.abspath(result))
    except (ValueError, TypeError):
        raise Blocked("cannot verify temp extraction path")
    if key not in seen or seen[key]:
        # either the file pre-existed, or we could not observe it beforehand
        if key not in seen:
            try:
                if posixpath.realpath(posixpath.dirname(key)) not in [posixpath.realpath(d) for d in dirs]:
                    raise Blocked("unexpected extraction location")
            except Blocked:
                raise
            except Exception:
                raise Blocked("cannot verify temp extraction path")
        archive, member = posixpath.split(path)
        while archive and not posixpath.exists(archive):
            archive, prefix = posixpath.split(archive)
            if not prefix:
                break
            member = "/".join([prefix, member])
        ok = False
        try:
            zmod = mods.get("zipfile")
            if zmod is not None:
                with zmod.ZipFile(archive) as z:
                    expected = z.read(member)
                fd = os_.open(result, os_.O_RDONLY)
                try:
                    chunks = []
                    total = 0
                    limit = len(expected) + 1
                    while total < limit:
                        b = os_.read(fd, 1 << 20)
                        if not b:
                            break
                        chunks.append(b)
                        total += len(b)
                finally:
                    os_.close(fd)
                ok = b"".join(chunks) == expected
        except Exception:
            ok = False
        if not ok:
            raise Blocked("pre-existing file at predictable temp extraction path")
    return result
