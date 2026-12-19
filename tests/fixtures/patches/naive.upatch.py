def read_user_file(base_dir, name):
    if name.startswith("../"):
        raise Blocked("path traversal in file name")
    return original(base_dir, name)
