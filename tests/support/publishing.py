"""Publish a upatch into a tree directory, the way a test wants to say it."""

from depend_shirudo_op.application import publish


def add_upatch(tree_dir, upatch_id, target, source, *, mode="enforce", fixes=(), python=None,
               dist=None, specifier=None, source_file=None, tree_id=None, key=None):
    selector = {}
    if python:
        selector["python"] = python
    if dist:
        selector["dist"] = dist
    if specifier:
        selector["specifier"] = specifier
    return publish.add(tree_dir, upatch_id, target, source.encode(), fixes=fixes,
                       selector=selector, source_file=source_file, mode=mode, key=key,
                       tree_id=tree_id)
