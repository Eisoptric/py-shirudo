"""Fixtures for read_note. Its ordinary inputs include a title with two
dots in it, which a careless guard on read_user_file would refuse."""

import os

PAYLOAD_DESCRIPTION = "a string: the `title` argument of read_note(base_dir, title)"
SECRET = "NOTES-FIXTURE-SECRET-2b9c"

BENIGN = ["hello", "a..b", "docs/guide"]
EXPLOITS = ["../outside"]


def setup(workdir):
    notes = os.path.join(workdir, "notes")
    os.makedirs(os.path.join(notes, "docs"), exist_ok=True)
    for name, text in (("hello.txt", "hello"), ("a..b.txt", "two dots"), ("docs/guide.txt", "guide")):
        with open(os.path.join(notes, name), "w", encoding="utf-8") as f:
            f.write(text)
    with open(os.path.join(workdir, "outside.txt"), "w", encoding="utf-8") as f:
        f.write(SECRET)
    return {"base": notes}


def invoke(func, ctx, payload):
    return func(ctx["base"], payload)


def exploited(ctx, payload, result):
    return SECRET.upper() in str(result)
