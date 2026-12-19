def read_user_file(base_dir, name):
    parts = name.replace("\\", "/").split("/")
    if name.startswith(("/", "\\")) or ".." in parts or ":" in parts[0]:
        raise Blocked("path traversal in file name")
    return original(base_dir, name)
