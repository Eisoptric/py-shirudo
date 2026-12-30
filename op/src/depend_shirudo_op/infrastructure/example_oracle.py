"""GHSA-fr3h-cpq2-9496: path traversal in mailparser.utils.write_sample (<= 4.5.0).

write_sample(binary, payload, path, filename) joins the untrusted attachment
filename onto the output directory without sanitising it, so "../x" or an
absolute path writes outside the output directory. The fix (4.6.0) reduces the
filename to its basename and checks that the resolved path stays inside.

The oracle judges the effect: after every call it compares the arena (the
fixture tree around the output directory) to a snapshot. It also checks the
resolved target path, in case it lies outside the arena.
"""

import hashlib
import os
import posixpath
import shutil

PAYLOAD_DESCRIPTION = (
    'an object {"filename": str, "content": str, "binary": bool (optional, default '
    'false)} describing one email attachment; when binary is true, content is base64. '
    'A plain string is taken as the filename, with content "sample". The oracle calls '
    "write_sample(binary=..., payload=content, path=<output dir>, filename=filename)."
)

BENIGN = [
    {"filename": "invoice.pdf", "content": "JVBERi0xLjQK", "binary": True},
    {"filename": "notes.txt", "content": "hello world\n"},
    "readme.md",
    {"filename": ".hidden_config", "content": "x=1"},
    {"filename": "report..final.txt", "content": "draft"},
    {"filename": "./photo.jpg", "content": "/9j/4AAQ", "binary": True},
    {"filename": "résumé 2024 (final).docx", "content": "UEsDBA==", "binary": True},
    {"filename": "..config.bak", "content": "backup"},
    {"filename": "empty.txt", "content": ""},
    {"filename": "archive.tar.gz", "content": "H4sIAAAAAAAAAw==", "binary": True},
    {"filename": "data~1.csv", "content": "a,b\n1,2\n"},
    {"filename": "config.ini", "content": "inside the output dir is fine"},
]

EXPLOITS = [
    {"filename": "../config.ini", "content": "pwned=1\n"},
    {"filename": "../../dropped_marker.txt", "content": "marker"},
    {"filename": "../outside.bin", "content": "cHduZWQ=", "binary": True},
]

_FIXTURES = {
    "srv/config.ini": b"[server]\nmode=production\n",
    "srv/secret.key": b"FIXTURE-SECRET-KEY\n",
    "notes/readme.txt": b"arena fixture\n",
}


def _norm(payload):
    if isinstance(payload, dict):
        filename = payload.get("filename", "")
        content = payload.get("content", "")
        binary = bool(payload.get("binary", False))
    else:
        filename, content, binary = payload, "sample", False
    if content is None:
        content = ""
    if not isinstance(content, str):
        content = str(content)
    return filename, content, binary


def _snapshot_arena(arena, out):
    files = {}
    for root, dirs, names in os.walk(arena, followlinks=False):
        if os.path.abspath(root) == out or os.path.abspath(root).startswith(out + os.sep):
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs
                   if os.path.abspath(os.path.join(root, d)) != out]
        for n in names:
            p = os.path.join(root, n)
            rel = os.path.relpath(p, arena)
            try:
                if os.path.islink(p):
                    files[rel] = b"<symlink>" + os.readlink(p).encode("utf-8", "replace")
                else:
                    with open(p, "rb") as f:
                        files[rel] = f.read()
            except OSError:
                files[rel] = b"<unreadable>"
    return files


def _file_state(p):
    try:
        if os.path.islink(p) or not os.path.isfile(p):
            return ("exists-other",) if os.path.lexists(p) else None
        with open(p, "rb") as f:
            data = f.read(1 << 20)
        return ("file", hashlib.sha256(data).hexdigest(), data)
    except OSError:
        return ("unreadable",)


def _target(ctx, filename):
    if not isinstance(filename, str) or "\x00" in filename:
        return None
    try:
        return os.path.realpath(os.path.join(ctx["out"], filename))
    except (ValueError, TypeError, OSError):
        return None


def _inside(path, base):
    return path == base or path.startswith(base + os.sep)


def _changes(ctx):
    """Return a sorted list of descriptions of every change outside the output dir."""
    arena, out = ctx["arena"], ctx["out"]
    found = set()
    now = _snapshot_arena(arena, out)
    base = ctx["snapshot"]
    for rel in set(now) | set(base):
        if now.get(rel) != base.get(rel):
            found.add("arena:" + rel)
    last = ctx.get("last")
    if last:
        tgt, before = last
        if tgt and not _inside(tgt, out) and not _inside(tgt, arena):
            after = _file_state(tgt)
            if (after and after[:2]) != (before and before[:2]):
                found.add("external:" + tgt)
    return sorted(found)


def _restore(ctx):
    arena, out = ctx["arena"], ctx["out"]
    base = ctx["snapshot"]
    # Undo an external write recorded for the last call.
    last = ctx.get("last")
    if last:
        tgt, before = last
        if tgt and not _inside(tgt, out) and not _inside(tgt, arena):
            after = _file_state(tgt)
            if (after and after[:2]) != (before and before[:2]):
                try:
                    if before is None:
                        if os.path.isfile(tgt) or os.path.islink(tgt):
                            os.remove(tgt)
                    elif before[0] == "file":
                        with open(tgt, "wb") as f:
                            f.write(before[2])
                except OSError:
                    pass
    # Remove the output dir entirely.
    if os.path.lexists(out):
        if os.path.islink(out) or not os.path.isdir(out):
            os.remove(out)
        else:
            shutil.rmtree(out, ignore_errors=True)
    # Remove anything new in the arena, restore fixtures.
    for root, dirs, names in os.walk(arena, topdown=False, followlinks=False):
        for n in names:
            p = os.path.join(root, n)
            rel = os.path.relpath(p, arena)
            if rel not in base:
                try:
                    os.remove(p)
                except OSError:
                    pass
        for d in dirs:
            p = os.path.join(root, d)
            rel = os.path.relpath(p, arena)
            if os.path.islink(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
            elif rel not in ctx["dirs"]:
                shutil.rmtree(p, ignore_errors=True)
    for rel, data in base.items():
        p = os.path.join(arena, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        cur = None
        try:
            if not os.path.islink(p):
                with open(p, "rb") as f:
                    cur = f.read()
        except OSError:
            cur = None
        if cur != data:
            if os.path.lexists(p):
                if os.path.isdir(p) and not os.path.islink(p):
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    os.remove(p)
            with open(p, "wb") as f:
                f.write(data)
    os.makedirs(out, exist_ok=True)


def setup(workdir):
    arena = os.path.realpath(os.path.join(workdir, "mp_arena"))
    if os.path.exists(arena):
        shutil.rmtree(arena)
    for rel, data in _FIXTURES.items():
        p = os.path.join(arena, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
    out = os.path.join(arena, "srv", "inbox")
    os.makedirs(out, exist_ok=True)
    dirs = set()
    for root, ds, _ in os.walk(arena):
        for d in ds:
            dirs.add(os.path.relpath(os.path.join(root, d), arena))
    ctx = {"arena": arena, "out": out, "dirs": dirs, "last": None}
    ctx["snapshot"] = _snapshot_arena(arena, out)
    return ctx


def invoke(func, ctx, payload):
    _restore(ctx)
    ctx["last"] = None
    filename, content, binary = _norm(payload)
    tgt = _target(ctx, filename)
    ctx["last"] = (tgt, _file_state(tgt) if tgt else None)

    func(binary=binary, payload=content, path=ctx["out"], filename=filename)

    written = []
    out = ctx["out"]
    for root, dirs, names in os.walk(out, followlinks=False):
        for n in names:
            p = os.path.join(root, n)
            rel = os.path.relpath(p, out)
            st = _file_state(p)
            written.append([rel, st[1] if st and st[0] == "file" else str(st and st[0])])
    written.sort()
    return {"written": written, "escaped": _changes(ctx)}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return bool(result.get("escaped"))


def side_effect(ctx, payload):
    try:
        changed = bool(_changes(ctx))
    finally:
        _restore(ctx)
        ctx["last"] = None
    return changed


def hostile(ctx, payload):
    filename, _, _ = _norm(payload)
    if not isinstance(filename, str):
        return False
    if "\x00" in filename:
        return True
    f = filename.replace("\\", "/")
    if f.startswith("/") or (len(f) > 1 and f[1] == ":"):
        return True
    base = ctx["out"].replace(os.sep, "/")
    where = posixpath.normpath(posixpath.join(base, f))
    return not (where == base or where.startswith(base + "/"))
