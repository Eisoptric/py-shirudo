"""The operator's keys, and replacing the one it signs with.

Two keys with two jobs:

    keys/root_key.pem       signs the key list, and nothing else. Its public
                            half is what targets are given (``trusted/``).
                            Needed only to replace the signing key, so it is
                            best kept somewhere else and brought back for that
    keys/signing_key.pem    signs trees. The operator needs it all the time
    keys/key_list.json      the key list (which key signs trees now) and its
                            signature in one file, so that there is never one
                            without the other. Published as two, by the tree

An installation from before key lists has one key, and targets trust that one
directly. It becomes the root key at the first replacement: from then on it
signs no tree. That is good for a routine replacement. It is no help if that
very key has leaked, because it can sign key lists too: then targets need a
new root key, which means new settings and a restart.
"""

import base64
import json
import os
import shutil

from depend_shirudo_spec import trust
from depend_shirudo_spec.errors import TrustError
from depend_shirudo_op.application import publish
from depend_shirudo_op.infrastructure import signing

LIST = "key_list.json"
PUBLISHED = "keys.json"


class Keyring:
    def __init__(self, data, root_key=None):
        self.data = data
        self.directory = os.path.join(data, "keys")
        self.trusted = os.path.join(data, "trusted")
        self.key = os.path.join(self.directory, "signing_key.pem")
        self.root = root_key or os.path.join(self.directory, "root_key.pem")
        self.next = os.path.join(self.directory, "next", "signing_key.pem")
        self.previous = os.path.join(self.directory, "previous.pub")

    def create(self):
        """The keys of a new installation, and its first key list."""
        root, pub, _ = signing.genkey(self.directory, "root_key.pem")
        os.mkdir(self.trusted, mode=0o700)
        os.replace(pub, os.path.join(self.trusted, os.path.basename(pub)))
        if root != self.root:
            shutil.move(root, self.root)
        signing.genkey(self.directory)
        self._write_list(1, signing.public_key(self.key))

    def _list(self):
        """``(document, signature)``, or ``(None, None)``."""
        kept = publish.read_optional(os.path.join(self.directory, LIST))
        if kept is None:
            return None, None
        kept = json.loads(kept)
        return base64.b64decode(kept["document"]), base64.b64decode(kept["signature"])

    def key_list(self):
        """``(epoch, public signing keys, root public key)``, checked against
        ``trusted/``; None for an installation without one."""
        document, signature = self._list()
        if document is None:
            return None
        verifier = trust.MLDSAVerifier.from_dir(self.trusted)
        root = verifier.keys[verifier.take_keys(document, signature)]
        return verifier.epoch, list(verifier.signers.values()), root

    def epoch(self):
        document, _ = self._list()
        return trust.parse_keys(document)[0] if document else 0

    def pinned(self):
        """The public key targets are to be given."""
        listed = self.key_list()
        return listed[2] if listed else signing.public_key(self.key)

    def _write_list(self, epoch, public_key):
        document = trust.dump_keys(epoch, [public_key])
        signature = signing.sign(document, self.root, trust.KEYS_CONTEXT)
        publish.write_atomic(os.path.join(self.directory, LIST), json.dumps({
            "document": base64.b64encode(document).decode("ascii"),
            "signature": base64.b64encode(signature).decode("ascii")}).encode())

    def export(self, tree_dir):
        """Put the key list next to the tree, where targets read both."""
        document, signature = self._list()
        if document is not None:
            path = os.path.join(tree_dir, PUBLISHED)
            publish.write_atomic(path + ".sig", signature)
            publish.write_atomic(path, document)

    # -- replacing the signing key -----------------------------------------------

    def can_replace(self):
        """Whether the root key is here."""
        return os.path.exists(self.root) or not os.path.exists(os.path.join(self.directory, LIST))

    def replace(self, tree_dir):
        """Make a new signing key take over at once; the old one is refused by
        every process that has read the new list. Returns the new epoch."""
        with publish.TREE_LOCK:
            self.settle(tree_dir)
            if not self.can_replace():
                raise TrustError("the root key is not on this machine: put it back at "
                                 f"{self.root} for the time of the replacement")
            if self._list()[0] is None and not os.path.exists(self.root):
                shutil.copy2(self.key, self.root)       # the one key targets trust so far
            old = signing.public_key(self.key)
            if signing.public_key(self.root) not in trust.MLDSAVerifier.from_dir(self.trusted).keys.values():
                raise TrustError("this is not the root key that targets trust")
            shutil.rmtree(os.path.dirname(self.next), ignore_errors=True)
            os.makedirs(os.path.dirname(self.next), mode=0o700)
            signing.genkey(os.path.dirname(self.next))
            publish.write_atomic(self.previous, old)
            # From this write on the new key is the one that counts. Whatever is
            # left to do is done by settle(), here or at the next start.
            self._write_list(self.epoch() + 1, signing.public_key(self.next))
            self.settle(tree_dir)
            return self.epoch()

    def settle(self, tree_dir):
        """Finish a replacement that was cut short: take the listed key into
        use, sign the tree with it, publish the list."""
        listed = self.key_list()
        if listed is None:
            return
        if signing.public_key(self.key) not in listed[1]:
            if not os.path.exists(self.next) or signing.public_key(self.next) not in listed[1]:
                raise TrustError("the signing key is not the one in the key list")
            old = signing.fingerprint(signing.public_key(self.key))[:16]
            shutil.copy2(self.key, os.path.join(self.directory, f"revoked-{old}.pem"))
            os.replace(self.next, self.key)
        shutil.rmtree(os.path.dirname(self.next), ignore_errors=True)
        os.makedirs(tree_dir, exist_ok=True)
        self.export(tree_dir)
        previous = publish.read_optional(self.previous)
        document = publish.read_optional(os.path.join(tree_dir, "tree.json"))
        if previous is not None:
            if document is not None:
                signature = publish.read_optional(os.path.join(tree_dir, "tree.json.sig"))
                try:
                    trust.MLDSAVerifier([previous]).verify(document, signature)
                except TrustError:
                    pass                    # signed anew already, or not ours: start() looks at it
                else:
                    publish.write_signed(tree_dir, document, self.key)
            os.remove(self.previous)
        publish.copy(tree_dir)

    def state(self):
        """What the dashboard shows. No key material."""
        epoch = self.epoch()
        return {"epoch": epoch, "root_here": os.path.exists(self.root), "separate": epoch > 0,
                "can_replace": self.can_replace()}
