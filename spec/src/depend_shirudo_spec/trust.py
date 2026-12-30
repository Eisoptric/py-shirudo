"""Where the tree's signature is checked.

The engine calls ``verifier.verify(document, signature)`` on the exact
bytes of every new tree document before it parses them. The operations in
a verified document pin each payload by SHA-256, so one signature covers
the whole set.

One algorithm, ML-DSA-87, and no negotiation: there is nothing to
downgrade to. The signature is the raw 4627-byte ML-DSA signature over
the document with the context string ``pyshirudo-tree-v1``. Trusted keys
are raw 2592-byte public keys in ``*.pub`` files, put into the image when
it is built.

Those pinned keys sign trees themselves until there is a **key list**: a
document next to the tree that names the keys that sign trees now, signed by
a pinned key with a context string of its own.

    {"schema": 1, "epoch": 2, "signers": ["<base64 raw public key>"]}

Once a process has accepted a list, only the keys in it may sign a tree, and
only a list with a higher epoch replaces it. So a signing key is replaced, and
the old one refused, without touching what a target is configured with.
"""

import hashlib
import os

from depend_shirudo_spec.errors import TrustError

PUBLIC_KEY_BYTES = 2592   # ML-DSA-87; mldsa.py is imported only when there is a tree to check

CONTEXT = b"pyshirudo-tree-v1"
KEYS_CONTEXT = b"pyshirudo-keys-v1"
MAX_KEYS_BYTES = 64 << 10
MAX_SIGNERS = 8


def fingerprint(public_key):
    return hashlib.sha256(public_key).hexdigest()


def dump_keys(epoch, public_keys):
    import base64
    import json

    return (json.dumps({"schema": 1, "epoch": epoch, "signers": [
        base64.b64encode(key).decode("ascii") for key in public_keys]}, indent=1) + "\n").encode()


def parse_keys(document):
    """``(epoch, [public key])``. Strict: anything unexpected is refused."""
    import base64
    import json

    try:
        doc = json.loads(document.decode("utf-8"))
        if set(doc) != {"schema", "epoch", "signers"} or type(doc["schema"]) is not int or doc["schema"] != 1:
            raise ValueError("unexpected keys or schema")
        epoch, signers = doc["epoch"], doc["signers"]
        if type(epoch) is not int or not 1 <= epoch < 2 ** 53:
            raise ValueError("bad epoch")
        if not isinstance(signers, list) or not 1 <= len(signers) <= MAX_SIGNERS:
            raise ValueError("bad signers")
        keys = [base64.b64decode(text, validate=True) for text in signers]
        if any(len(key) != PUBLIC_KEY_BYTES for key in keys):
            raise ValueError("a signer is not a raw ML-DSA-87 public key")
    except (ValueError, TypeError, AttributeError) as error:
        raise TrustError(f"the key list is not valid: {error}", "keys_invalid") from None
    return epoch, keys


class MLDSAVerifier:
    name = "ml-dsa-87"

    def __init__(self, public_keys, min_epoch=0):
        self.keys = {}
        for key in public_keys:
            if len(key) != PUBLIC_KEY_BYTES:
                raise TrustError("a trusted key is not a raw ML-DSA-87 public key")
            self.keys[fingerprint(key)] = bytes(key)
        if not self.keys:
            raise TrustError("no trusted keys")
        self.signers = dict(self.keys)      # who may sign a tree now
        self.epoch = 0                      # of the key list that says so; 0: there is none
        self.min_epoch = min_epoch          # a list older than this is not good enough
        self._list = None

    def take_keys(self, document, signature):
        """Accept a key list. Returns the fingerprint of the pinned key that
        signed it, or None if it is the one in use already."""
        if document == self._list:
            return None
        if signature is None:
            raise TrustError("the key list is not signed", "keys_untrusted")
        from depend_shirudo_spec import mldsa

        for fp, key in self.keys.items():
            if mldsa.verify(key, document, signature, KEYS_CONTEXT):
                break
        else:
            raise TrustError("no pinned key signed the key list", "keys_untrusted")
        epoch, signers = parse_keys(document)
        if epoch < max(self.epoch, self.min_epoch):
            raise TrustError(f"the key list went back from epoch {max(self.epoch, self.min_epoch)} "
                             f"to {epoch}", "keys_rollback")
        if epoch == self.epoch:
            raise TrustError(f"two different key lists claim epoch {epoch}", "keys_equivocation")
        self.epoch, self._list = epoch, document
        self.signers = {fingerprint(key): key for key in signers}
        return fp

    @classmethod
    def from_dir(cls, directory):
        keys = []
        for name in sorted(os.listdir(directory)):
            if name.endswith(".pub"):
                with open(os.path.join(directory, name), "rb") as f:
                    keys.append(f.read(PUBLIC_KEY_BYTES + 1))
        return cls(keys)

    @classmethod
    def from_text(cls, text):
        """Keys given as text, for platforms where a secret is an environment
        variable and not a file: one or more base64 (or hex) raw public keys,
        separated by commas or whitespace."""
        import base64
        import binascii

        keys = []
        for part in text.replace(",", " ").split():
            try:
                keys.append(bytes.fromhex(part) if len(part) == 2 * PUBLIC_KEY_BYTES
                            else base64.b64decode(part, validate=True))
            except (ValueError, binascii.Error):
                raise TrustError("a key in DEPEND_SHIRUDO_KEYS is neither base64 nor hex") from None
        return cls(keys)

    def verify(self, document, signature):
        """Return the fingerprint of the trusted key that signed ``document``."""
        if signature is None:
            raise TrustError("the tree is not signed")
        if self.epoch < self.min_epoch:
            raise TrustError(f"no key list of epoch {self.min_epoch} or later was seen yet", "keys_missing")
        from depend_shirudo_spec import mldsa

        for fp, key in self.signers.items():
            if mldsa.verify(key, document, signature, CONTEXT):
                return fp
        raise TrustError("no trusted key made this signature")


class UnsignedVerifier:
    """Test double for synthetic fixtures. Never selected by the target boot path."""

    name = "unsigned"

    def verify(self, document, signature):
        return None


class RejectAll:
    """The default when nothing is configured: refuse every tree."""

    name = "reject-all"

    def verify(self, document, signature):
        raise TrustError("no signature verifier is configured")
