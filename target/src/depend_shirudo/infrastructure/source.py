"""Where the engine reads a tree and its payloads from.

One layout, wherever it is kept:

``LocalDirSource`` reads a directory that something else filled (a sidecar,
a mounted volume); the application process then opens no connection.
``HttpSource`` reads the same files from a URL.

    <dir>/tree.json            the tree document
    <dir>/tree.json.sig        its detached signature (optional in the PoC)
    <dir>/blobs/<sha256>.py    payloads, named by digest
    <dir>/keys.json, .sig      which keys sign trees now, if that is said (``trust.py``)
"""

import os
import re

from depend_shirudo_spec.trust import MAX_KEYS_BYTES
from depend_shirudo_spec.tree import MAX_BLOB_BYTES, MAX_TREE_BYTES
from depend_shirudo.errors import TreeError

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _read_capped(path, cap):
    with open(path, "rb") as f:
        data = f.read(cap + 1)
    if len(data) > cap:
        raise TreeError(f"{os.path.basename(path)} is larger than {cap} bytes")
    return data


class LocalDirSource:
    def __init__(self, directory):
        self.directory = directory

    def read_tree(self):
        """Return ``(document, signature)``; ``(None, None)`` if no tree exists."""
        return self._signed("tree.json", MAX_TREE_BYTES)

    def read_keys(self):
        return self._signed("keys.json", MAX_KEYS_BYTES)

    def _signed(self, name, cap):
        path = os.path.join(self.directory, name)
        try:
            document = _read_capped(path, cap)
        except FileNotFoundError:
            return None, None
        try:
            signature = _read_capped(path + ".sig", 64 << 10)
        except FileNotFoundError:
            signature = None
        return document, signature

    def read_blob(self, sha256):
        if not _HEX64.match(sha256):
            raise TreeError("payload digest is not 64 hex characters")
        return _read_capped(os.path.join(self.directory, "blobs", sha256 + ".py"), MAX_BLOB_BYTES)


class HttpSource:
    """Reads the same layout over HTTP(S), from anything that serves files:
    the operator service, an object store, a CDN, nginx.

        GET <base>/tree.json           the tree document (404: none yet)
        GET <base>/tree.json.sig       its detached signature (404: unsigned)
        GET <base>/blobs/<sha256>.py   one payload
        GET <base>/keys.json, .sig     the key list (404: there is none)

    The transport and the host are not trusted. The engine checks the
    signature on the tree and every payload's digest, so whoever serves the
    files can withhold updates but cannot make a process load anything else.
    ``auth`` is sent as the Authorization header, for a private location.
    """

    def __init__(self, base_url, auth=None, timeout=5, *, desktop_tls=None):
        from depend_shirudo_spec import transport

        self.desktop_tls = desktop_tls
        self.base = transport.endpoint(base_url) if auth or desktop_tls else base_url.rstrip("/")
        self.auth = auth
        self.timeout = timeout

    def _get(self, path, cap):
        import urllib.error
        import urllib.request

        from depend_shirudo_spec import transport

        request = urllib.request.Request(self.base + path,
                                         headers={"Authorization": self.auth} if self.auth else {})
        try:
            if self.auth or self.desktop_tls:
                response = transport.send(request, timeout=self.timeout, desktop_tls=self.desktop_tls)
            else:
                response = urllib.request.urlopen(request, timeout=self.timeout)
            with response as r:
                data = r.read(cap + 1)
        except urllib.error.HTTPError as e:
            if e.code in (403, 404) and not self.auth or e.code == 404:
                # An object store answers 403 for a missing object when listing is not allowed.
                return None
            raise TreeError(f"{self.base} answered {e.code} for {path}", "source_error") from None
        except (urllib.error.URLError, OSError) as e:
            raise TreeError(f"cannot reach {self.base}: {getattr(e, 'reason', e)}",
                            "source_error") from None
        if len(data) > cap:
            raise TreeError(f"{path} is larger than {cap} bytes")
        return data

    def read_tree(self):
        document = self._get("/tree.json", MAX_TREE_BYTES)
        if document is None:
            return None, None
        return document, self._get("/tree.json.sig", 64 << 10)

    def read_keys(self):
        document = self._get("/keys.json", MAX_KEYS_BYTES)
        if document is None:
            return None, None
        return document, self._get("/keys.json.sig", 64 << 10)

    def read_blob(self, sha256):
        if not _HEX64.match(sha256):
            raise TreeError("payload digest is not 64 hex characters")
        blob = self._get(f"/blobs/{sha256}.py", MAX_BLOB_BYTES)
        if blob is None:
            raise TreeError("that payload is not published", "source_error")
        return blob
