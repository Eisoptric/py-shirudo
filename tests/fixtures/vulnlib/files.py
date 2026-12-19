"""Stands in for a third-party library with a path traversal bug."""

import os


def read_user_file(base_dir, name):
    # BUG: `name` may hold "../" and walk out of base_dir.
    with open(os.path.join(base_dir, name), encoding="utf-8") as f:
        return f.read()
