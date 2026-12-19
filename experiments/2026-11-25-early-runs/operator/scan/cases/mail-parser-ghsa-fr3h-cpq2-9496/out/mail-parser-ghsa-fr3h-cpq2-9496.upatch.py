def write_sample(binary, payload, path, filename):
    name = filename
    if isinstance(name, bytes):
        name = name.decode("utf-8", "surrogateescape")
    base_in = path
    if isinstance(base_in, bytes):
        base_in = base_in.decode("utf-8", "surrogateescape")
    if isinstance(name, str):
        if "\x00" in name:
            raise Blocked("NUL in filename")
        if isinstance(base_in, str):
            import posixpath
            try:
                base = posixpath.realpath(base_in)
                joined = posixpath.join(base, name)
                resolved = posixpath.realpath(joined)
                contained = posixpath.commonpath((base, resolved)) == base
            except ValueError:
                contained = False
            if not contained:
                raise Blocked("attachment path escapes output directory")
            if posixpath.islink(joined):
                raise Blocked("attachment target is a symlink")
    return original(binary=binary, payload=payload, path=path, filename=filename)
