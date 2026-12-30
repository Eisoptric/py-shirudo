"""A tree directory on the operator's disk, and everything that rewrites it.

    <dir>/tree.json            the tree document
    <dir>/tree.json.sig        its signature
    <dir>/blobs/<sha256>.py    payloads

The commands, the scan's worker threads, the promotion check and the
operator service all change the tree through these functions, under
``TREE_LOCK``.
"""

import hashlib
import os
import threading

from depend_shirudo_spec import gate, tree as tree_mod
from depend_shirudo_op.domain import shape
from depend_shirudo_op.errors import ForgeError

# Everything that rewrites a tree directory holds this: the scan's worker
# threads, the promotion check and the operator service's actions.
TREE_LOCK = threading.RLock()


def sha256_file(path):
    with open(path, "rb") as file:
        return hashlib.sha256(file.read()).hexdigest()


def write_atomic(path, data):
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    os.replace(tmp, path)


def load_tree(directory, tree_id):
    path = os.path.join(directory, "tree.json")
    try:
        with open(path, "rb") as file:
            return tree_mod.parse(file.read())
    except FileNotFoundError:
        return tree_mod.Tree(tree_id or "default", 0, [])


def write_signed(directory, document, key):
    """Write the tree and its signature so a reader never pairs a new tree
    with an old signature: the signature goes first. Without a key, a stale
    signature is removed."""
    path = os.path.join(directory, "tree.json")
    if key:
        from depend_shirudo_op.infrastructure import signing

        write_atomic(path + ".sig", signing.sign(document, key))
    else:
        try:
            os.remove(path + ".sig")
        except FileNotFoundError:
            pass
    write_atomic(path, document)


# Called with the tree directory after every publish: the place to copy it
# to wherever targets read it from. One that returns False is called again
# until it works (``copy_again``): a withdrawal that is not copied is none.
AFTER_PUBLISH = []
NOT_COPIED = set()      # tree directories whose last copy failed


def copy(directory):
    """Run the hooks. False if one of them failed."""
    done = [hook(directory) for hook in AFTER_PUBLISH]
    if False in done:
        NOT_COPIED.add(directory)
    else:
        NOT_COPIED.discard(directory)
    return False not in done


def copy_again():
    with TREE_LOCK:
        for directory in list(NOT_COPIED):
            copy(directory)


def publish(directory, tree, key=None):
    tree.generation += 1
    document = tree.dumps()
    tree_mod.parse(document)  # never publish what a node would refuse
    write_signed(directory, document, key)
    copy(directory)
    return tree


def command_hook(command, log=print):
    """A hook that runs ``command`` with ``{dir}`` replaced by the tree
    directory: ``aws s3 sync {dir} s3://bucket/tree``, ``gsutil -m rsync -r
    {dir} gs://bucket/tree``, ``rsync -a {dir}/ host:/srv/tree/``. No shell is
    involved. A failure is logged and does not undo the publish: targets keep
    what they have until a later copy succeeds, and it is tried again.

    A reader may catch the copy halfway, with a new tree and an old
    signature. It then refuses that tree and looks again a few seconds later."""
    import shlex
    import subprocess

    argv = shlex.split(command)

    def hook(directory):
        cmd = [part.replace("{dir}", directory) for part in argv]
        try:
            done = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        except (OSError, subprocess.SubprocessError) as error:
            log(f"publish command failed: {type(error).__name__}: {error}")
            return False
        if done.returncode != 0:
            tail = (done.stderr or done.stdout).strip().splitlines()[-1:] or [""]
            log(f"publish command exited {done.returncode}: {tail[0][:200]}")
            return False
        log(f"published the tree with: {cmd[0]}")
        return True

    return hook


def signed_note(key):
    return "signed" if key else "UNSIGNED"


def enforce(tree, upatch):
    fields = {name: getattr(upatch, name) for name in upatch.__slots__}
    fields.update(seq=len(tree.operations) + 1, mode="enforce")
    tree.operations.append(tree_mod.Operation(**fields))


def add(tree_dir, upatch_id, target, payload, *, fixes=(), selector=None, source_file=None,
        mode="observe", key=None, tree_id=None):
    """Add one upatch to a tree directory and publish. ``payload`` is its
    source, as bytes. The payload is written before the tree names it."""
    gate.check(payload, upatch_id)
    shape.check_refusals(payload)
    digest = hashlib.sha256(payload).hexdigest()
    os.makedirs(os.path.join(tree_dir, "blobs"), exist_ok=True)
    write_atomic(os.path.join(tree_dir, "blobs", digest + ".py"), payload)
    tree = load_tree(tree_dir, tree_id)
    tree.operations.append(tree_mod.Operation(
        seq=len(tree.operations) + 1, op="add", id=upatch_id, target=target,
        payload_sha256=digest, fixes=list(fixes), selector=dict(selector or {}),
        source_sha256=sha256_file(source_file) if source_file else None,
        mode=mode,
    ))
    return publish(tree_dir, tree, key)


def _published(tree, upatch_id):
    """The upatch as the tree has it now, or a ForgeError."""
    upatch = tree.desired().get(upatch_id)
    if upatch is None:
        raise ForgeError(f"'{upatch_id}' is not in the tree's current set", "not_in_tree")
    return upatch


def promote(tree_dir, upatch_id, key=None):
    """Make an observe-mode upatch enforce."""
    tree = load_tree(tree_dir, None)
    upatch = _published(tree, upatch_id)
    if upatch.mode == "enforce":
        raise ForgeError(f"'{upatch_id}' already enforces", "already_enforcing")
    enforce(tree, upatch)
    return publish(tree_dir, tree, key)


def withdraw(tree_dir, upatch_id, key=None):
    """Take a upatch out of the tree: targets unload it."""
    tree = load_tree(tree_dir, None)
    _published(tree, upatch_id)
    tree.operations.append(tree_mod.Operation(
        seq=len(tree.operations) + 1, op="delete", id=upatch_id))
    return publish(tree_dir, tree, key)


def stage(tree_dir, case, candidate, key):
    """Add an accepted candidate to a tree directory, in observe mode."""
    selector = {"dist": case.package, "specifier": f"=={case.version}"}
    return add(tree_dir, case.id, case.target, candidate.encode(), fixes=case.fixes,
               selector=selector, source_file=case.source_path, mode="observe", key=key,
               tree_id="scan")


def read_optional(path):
    try:
        with open(path, "rb") as file:
            return file.read()
    except FileNotFoundError:
        return None
