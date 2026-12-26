"""What the red team keeps between runs, so that a model is not asked the
same thing twice: the attack scripts it wrote."""

import json
import os


def _read_json(path, default):
    try:
        with open(path, encoding="utf-8") as file:
            return json.load(file)
    except (OSError, ValueError):
        return default


def _write_json(path, document):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as file:
        json.dump(document, file, indent=1)


class ScriptStore:
    """HTTP attack scripts: one file per advisory. A script is kept for what
    it was written against (in the white box the application's source, in
    the black box its API surface); when that changes it is written anew."""

    def __init__(self, directory):
        self.directory = directory

    def path(self, advisory_id):
        return os.path.join(self.directory, advisory_id + ".json")

    def load(self, advisory_id, source_sha256):
        """The kept entry for this advisory and source, or None. Its
        ``script`` is None when the model found no way in."""
        document = _read_json(self.path(advisory_id), None)
        if document is None or document.get("source_sha256") != source_sha256:
            return None
        return document

    def working_script(self, advisory_id):
        """A script kept for this advisory that worked, whatever it was
        planned against, or None. An attacker who knows more can always do
        what one who knows less did; whether it still works is found out by
        running it."""
        document = _read_json(self.path(advisory_id), None)
        if document and document.get("script"):
            return document
        return None

    def save(self, advisory_id, source_sha256, script, needs, plan, entry="", packages=(),
             rejected=None):
        """``rejected`` goes with a ``script`` of None: what was found when
        every script that worked did so on the fixed release as well."""
        document = {"id": advisory_id, "source_sha256": source_sha256, "script": script,
                    "needs": needs, "plan": plan, "entry": entry, "packages": list(packages)}
        if rejected and not script:
            document["rejected"] = dict(rejected)
        _write_json(self.path(advisory_id), document)

    def chain_path(self, advisory_id):
        return os.path.join(self.directory, "chains", advisory_id + ".json")

    def load_chain(self, advisory_id, source_sha256, depth):
        """The further steps kept for this advisory and source, or None.
        They are reused only when they were asked for at least as deep."""
        document = _read_json(self.chain_path(advisory_id), None)
        if document is None or document.get("source_sha256") != source_sha256 \
                or document.get("depth", 0) < depth:
            return None
        return document.get("steps") or []

    def save_chain(self, advisory_id, source_sha256, depth, steps):
        _write_json(self.chain_path(advisory_id), {"id": advisory_id, "source_sha256": source_sha256,
                                                   "depth": depth, "steps": list(steps)})
