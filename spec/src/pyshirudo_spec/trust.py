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
"""

import hashlib
import os

from pyshirudo_spec.errors import TrustError

PUBLIC_KEY_BYTES = 2592   # ML-DSA-87; mldsa.py is imported only when there is a tree to check

CONTEXT = b"pyshirudo-tree-v1"


def fingerprint(public_key):
    return hashlib.sha256(public_key).hexdigest()


class MLDSAVerifier:
    name = "ml-dsa-87"

    def __init__(self, public_keys):
        self.keys = {}
        for key in public_keys:
            if len(key) != PUBLIC_KEY_BYTES:
                raise TrustError("a trusted key is not a raw ML-DSA-87 public key")
            self.keys[fingerprint(key)] = bytes(key)
        if not self.keys:
            raise TrustError("no trusted keys")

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
                raise TrustError("a key in PYSHIRUDO_KEYS is neither base64 nor hex") from None
        return cls(keys)

    def verify(self, document, signature):
        """Return the fingerprint of the trusted key that signed ``document``."""
        if signature is None:
            raise TrustError("the tree is not signed")
        from pyshirudo_spec import mldsa

        for fp, key in self.keys.items():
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
