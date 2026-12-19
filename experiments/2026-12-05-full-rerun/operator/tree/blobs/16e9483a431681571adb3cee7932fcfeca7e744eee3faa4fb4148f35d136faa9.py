def write_sample(binary, payload, path, filename):
    if isinstance(filename, str) and isinstance(path, str):
        if "\x00" in filename:
            raise Blocked("null byte in filename", instead=ValueError("Invalid attachment filename"))
        sample = os.path.join(path, filename)
        base = os.path.realpath(path)
        resolved = os.path.realpath(sample)
        try:
            contained = os.path.commonpath((base, resolved)) == base
        except ValueError:
            contained = False
        if not contained or os.path.islink(sample):
            raise Blocked("output path escapes directory", instead=ValueError("Attachment path escapes the output directory"))
    return original(binary, payload, path, filename)
