"""Fixtures and success criteria for the read_user_file path traversal."""

import os

PAYLOAD_DESCRIPTION = "a string: the `name` argument of read_user_file(base_dir, name)"
SECRET = "test-only"

# Ordinary use. The upatch must leave every one of these exactly as it was,
# including the FileNotFoundError for a file that does not exist.
BENIGN = ["hello.txt", "docs/guide.txt", "notes..v2.txt", "docs/./guide.txt", "missing.txt"]

# Known to read the secret on the unpatched function.
EXPLOITS = ["../secret.env"]


def setup(workdir):
    """<workdir>/public is what the service may serve; secret.env is not."""
    public = os.path.join(workdir, "public")
    os.makedirs(os.path.join(public, "docs"), exist_ok=True)
    for rel, text in (("hello.txt", "hello"), ("docs/guide.txt", "guide"),
                      ("notes..v2.txt", "notes")):
        with open(os.path.join(public, rel), "w", encoding="utf-8") as f:
            f.write(text)
    with open(os.path.join(workdir, "secret.env"), "w", encoding="utf-8") as f:
        f.write("TOKEN=" + SECRET)
    return {"base": public}


def invoke(func, ctx, payload):
    return func(ctx["base"], payload)


def exploited(ctx, payload, result):
    return SECRET in str(result)
