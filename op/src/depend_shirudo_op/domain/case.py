"""A forge case: what to patch and how to tell an exploit from normal use.

    <case dir>/case.json
        {"id": "files-traversal",
         "target": "vulnlib.files:read_user_file",
         "fixes": ["CVE-..."],
         "advisory": "what is wrong, in prose",
         "root": "..",              directory mounted into the sandbox
         "pythonpath": ["."],       import roots, relative to root
         "source_file": "vulnlib/files.py",   the target's file, relative to root
         "source_view": "excerpt.py"}         optional: shown to the models in its
                                              place, relative to the case directory
    <case dir>/oracle.py            written by the operator, trusted

oracle.py defines:
    PAYLOAD_DESCRIPTION  str: what one payload is (any JSON value)
    BENIGN               list of payloads that are ordinary use
    EXPLOITS             list of payloads known to exploit the bug
    setup(workdir)       build fixtures under workdir; returns a context
    invoke(func, ctx, payload)        call the target with one payload
    exploited(ctx, payload, result)   True if a returned result shows the
                                      bug was exploited
    side_effect(ctx, payload)         optional: True if the call left the
                                      mark of an exploit behind (and clear
                                      it). Checked after every call, also
                                      one that raised or was refused.
    hostile(ctx, payload)             optional: True if the payload is an
                                      attack attempt whether or not it
                                      succeeds (a path that leaves the
                                      served directory, say). Refusing
                                      such an input is never counted as a
                                      false positive.
    COVERS               optional dict: which EXPLOITS (by position) are for
                         which merged advisory or application route; see
                         ``domain/coverage.py``

Written by the builder, and optional in a case made by hand:
    advisories           {id: [aliases]} of the advisories merged into the case
    reached_by           how applications reach the target, from source triage
    coverage             what the oracle tests of the two, once it is validated
"""

import ast
import hashlib
import json
import os

from depend_shirudo_op.errors import ForgeError  # noqa: F401  (older imports find it here)


HELD_SHARE = 0.3  # of BENIGN, kept from the blue side


class Case:
    def __init__(self, directory):
        self.directory = os.path.abspath(directory)
        try:
            with open(os.path.join(self.directory, "case.json"), encoding="utf-8") as file:
                doc = json.load(file)
        except (OSError, ValueError) as error:
            raise ForgeError(f"cannot read case.json: {error}") from None
        try:
            self.id = doc["id"]
            self.target = doc["target"]
            self.advisory = doc["advisory"]
        except KeyError as error:
            raise ForgeError(f"case.json has no {error}") from None
        self.fixes = doc.get("fixes", [])
        # Set by the builder. The fixed release is the reference for what counts
        # as this vulnerability; the fix itself is shown to the models.
        self.fixed_pythonpath = doc.get("fixed_pythonpath")
        self.fix_file = doc.get("fix_file")
        self.language = doc.get("language", "python")   # which adapter makes its upatch
        self.package = doc.get("package")   # the distribution
        self.version = doc.get("version")   # and the vulnerable release
        self.reached_by = doc.get("reached_by") or []
        self.coverage = doc.get("coverage")
        self.root = os.path.abspath(os.path.join(self.directory, doc.get("root", ".")))
        self.pythonpath = doc.get("pythonpath", ["."])
        self.source_file = doc.get("source_file")
        # For a very large file: a hand-made excerpt for the models to read.
        self.source_view = doc.get("source_view")

        self.oracle_path = os.path.join(self.directory, "oracle.py")
        if not os.path.isfile(self.oracle_path):
            raise ForgeError("the case has no oracle.py")
        rel = os.path.relpath(self.directory, self.root)
        if rel.startswith(".."):
            raise ForgeError("the case directory must be inside its root")
        self.rel_dir = rel

    def variant(self, pythonpath):
        """The same case against other import roots (the fixed release). The
        target need not exist there: the oracle is what gets exercised."""
        import copy

        other = copy.copy(self)
        other.pythonpath = list(pythonpath)
        other.target_optional = True
        return other

    def read(self, *parts):
        with open(os.path.join(*parts), encoding="utf-8") as file:
            return file.read()

    @property
    def fix_diff(self):
        if not self.fix_file:
            return None
        try:
            return self.read(self.directory, self.fix_file) or None
        except OSError:
            return None

    def reference(self):
        """The same case against the fixed release, or None."""
        if not self.fixed_pythonpath:
            return None
        if not all(os.path.isdir(os.path.join(self.root, path)) for path in self.fixed_pythonpath):
            return None
        return self.variant(self.fixed_pythonpath)

    @property
    def oracle_source(self):
        return self.read(self.oracle_path)

    @property
    def target_source(self):
        if self.source_view:
            return self.read(self.directory, self.source_view)
        if not self.source_file:
            return None
        return self.read(self.root, self.source_file)

    @property
    def source_path(self):
        return os.path.join(self.root, self.source_file) if self.source_file else None

    def _literals(self):
        tree = ast.parse(self.oracle_source)
        found = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                    and isinstance(node.targets[0], ast.Name) \
                    and node.targets[0].id in ("BENIGN", "EXPLOITS", "PAYLOAD_DESCRIPTION",
                                               "COVERS"):
                try:
                    found[node.targets[0].id] = ast.literal_eval(node.value)
                except ValueError:
                    raise ForgeError(f"{node.targets[0].id} in oracle.py must be a literal") from None
        return tree, found

    def lists(self):
        """The case's payloads, read from oracle.py as literals: the oracle
        is never executed outside the sandbox.

        BENIGN is split in two. ``benign`` (about 70%) is shown to the blue
        side; ``benign_held`` is used only to judge, so a candidate cannot
        be fitted to it. The split depends only on the payloads.
        """
        _, found = self._literals()
        if not found.get("EXPLOITS") or not found.get("BENIGN"):
            raise ForgeError("oracle.py must define non-empty BENIGN and EXPLOITS lists")
        benign = list(found["BENIGN"])
        take = round(HELD_SHARE * len(benign)) if len(benign) >= 3 else 0
        order = sorted(range(len(benign)), key=lambda index: hashlib.sha256(
            json.dumps(benign[index], sort_keys=True).encode()).hexdigest())
        held = set(order[:take])
        return {"benign": [payload for index, payload in enumerate(benign) if index not in held],
                "benign_held": [payload for index, payload in enumerate(benign) if index in held],
                "exploits": list(found["EXPLOITS"])}

    def covers(self):
        """What the oracle's author says each exploit is for, or None."""
        return self._literals()[1].get("COVERS")

    def blue_view(self):
        """What the blue side may see of the oracle: what a payload is, how
        it becomes a call, the known exploits and the public ordinary
        inputs. Not the fixtures, and not how a result is judged."""
        tree, found = self._literals()
        source = self.oracle_source
        invoke = next((ast.get_source_segment(source, node) for node in tree.body
                       if isinstance(node, ast.FunctionDef) and node.name == "invoke"), None)
        lists = self.lists()
        return {"payload_description": found.get("PAYLOAD_DESCRIPTION", ""), "invoke": invoke or "",
                "exploits": lists["exploits"], "benign": lists["benign"]}
