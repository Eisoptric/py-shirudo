"""A small OCI registry client and the tree-as-artifact layout.

The registry is not trusted. It can withhold or replay, but everything it
serves is checked: blobs against their digest, the tree against its
signature, payloads against the digests the signed tree pins.

A tree is one artifact at ``<repository>:<tag>``:

    layer  application/vnd.pyshirudo.tree.v1+json      the tree document
    layer  application/vnd.pyshirudo.tree.sig.v1       its ML-DSA-87 signature
    layer  application/vnd.pyshirudo.keys.v1+json      the key list, if there is one
    layer  application/vnd.pyshirudo.keys.sig.v1       its signature
    layer  application/vnd.pyshirudo.upatch.v1+python  one per current payload

References: ``oci://host[:port]/repo[:tag]`` (HTTPS) or ``oci+http://...``
for a plain-HTTP registry. Only anonymous access is implemented.
"""

import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from depend_shirudo_spec.tree import MAX_BLOB_BYTES, MAX_TREE_BYTES
from depend_shirudo_spec.errors import TreeError

MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
ARTIFACT_TYPE = "application/vnd.pyshirudo.tree.v1"
TREE_TYPE = "application/vnd.pyshirudo.tree.v1+json"
SIG_TYPE = "application/vnd.pyshirudo.tree.sig.v1"
KEYS_TYPE = "application/vnd.pyshirudo.keys.v1+json"
KEYS_SIG_TYPE = "application/vnd.pyshirudo.keys.sig.v1"
UPATCH_TYPE = "application/vnd.pyshirudo.upatch.v1+python"
EMPTY_TYPE = "application/vnd.oci.empty.v1+json"

_MAX_MANIFEST = 256 << 10
_MAX_SIG = 64 << 10
_TIMEOUT = 10
_REF = re.compile(
    r"^oci(\+http)?://(?P<host>[A-Za-z0-9.\-]+(:\d+)?|\[[0-9a-f:]+\](:\d+)?)"
    r"/(?P<repo>[a-z0-9]+(?:[._/-][a-z0-9]+)*)(?::(?P<tag>[\w][\w.-]{0,127}))?$"
)
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


class OCIError(TreeError):
    category = "registry_error"


def _digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Ref:
    def __init__(self, text):
        m = _REF.match(text)
        if not m:
            raise OCIError(f"'{text}' is not oci://host/repository[:tag]")
        self.base = ("http" if text.startswith("oci+http://") else "https") + "://" + m.group("host")
        self.repository = m.group("repo")
        self.tag = m.group("tag") or "stable"
        self.text = text

    def url(self, *parts):
        return f"{self.base}/v2/{self.repository}/" + "/".join(parts)


def _request(method, url, data=None, headers=None, cap=_MAX_MANIFEST, ok=(200,)):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as r:
            body = r.read(cap + 1)
            if len(body) > cap:
                raise OCIError(f"{method} {url}: response larger than {cap} bytes")
            if r.status not in ok:
                raise OCIError(f"{method} {url}: HTTP {r.status}")
            return r.status, r.headers, body
    except urllib.error.HTTPError as e:
        if e.code in ok:
            return e.code, e.headers, b""
        raise OCIError(f"{method} {url}: HTTP {e.code}") from None
    except (urllib.error.URLError, OSError) as e:
        raise OCIError(f"{method} {url}: {getattr(e, 'reason', e)}") from None


def get_blob(ref, digest, cap):
    if not _DIGEST.match(digest):
        raise OCIError(f"bad digest '{digest}'")
    _, _, body = _request("GET", ref.url("blobs", digest), cap=cap)
    if _digest(body) != digest:
        raise OCIError(f"blob {digest[:19]} does not match its digest", "digest_mismatch")
    return body


def get_manifest(ref):
    status, _, body = _request("GET", ref.url("manifests", ref.tag),
                               headers={"Accept": MANIFEST_TYPE}, ok=(200, 404))
    if status == 404:
        return None, None  # nothing published under this tag yet
    try:
        manifest = json.loads(body)
        layers = [(l["mediaType"], l["digest"]) for l in manifest["layers"]]
        artifact_type = manifest.get("artifactType")
    except (ValueError, KeyError, TypeError):
        raise OCIError("the manifest is not an OCI image manifest") from None
    if artifact_type != ARTIFACT_TYPE:
        raise OCIError(f"artifactType is {artifact_type!r}, not a depend-shirudo tree")
    return _digest(body), layers


class RegistrySource:
    """Reads the tree straight from a registry, into memory only."""

    def __init__(self, reference):
        self.ref = reference if isinstance(reference, Ref) else Ref(reference)
        self._manifest_digest = None
        self._cached = (None, None)
        self._keys_digests, self._keys = None, (None, None)

    def read_keys(self):
        """The key list and its signature, or ``(None, None)``."""
        _, layers = get_manifest(self.ref)
        found = [[d for t, d in layers or [] if t == kind] for kind in (KEYS_TYPE, KEYS_SIG_TYPE)]
        if found == [[], []]:
            return None, None
        if [len(digests) for digests in found] != [1, 1]:
            raise OCIError("the artifact must hold one key list and one signature of it")
        if found != self._keys_digests:
            self._keys = tuple(get_blob(self.ref, digest, _MAX_SIG) for (digest,) in found)
            self._keys_digests = found
        return self._keys

    def read_tree(self):
        digest, layers = get_manifest(self.ref)
        if digest is None:
            return None, None
        if digest == self._manifest_digest:
            return self._cached
        trees = [d for t, d in layers if t == TREE_TYPE]
        sigs = [d for t, d in layers if t == SIG_TYPE]
        if len(trees) != 1 or len(sigs) > 1:
            raise OCIError("the artifact must hold one tree layer and at most one signature layer")
        document = get_blob(self.ref, trees[0], MAX_TREE_BYTES)
        signature = get_blob(self.ref, sigs[0], _MAX_SIG) if sigs else None
        self._manifest_digest, self._cached = digest, (document, signature)
        return self._cached

    def read_blob(self, sha256):
        return get_blob(self.ref, "sha256:" + sha256, MAX_BLOB_BYTES)
