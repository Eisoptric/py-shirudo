"""Publish a tree to an OCI registry. Targets only ever read one
(``pyshirudo.oci``); writing is the operator's side."""

import json
import os
import urllib.parse

from pyshirudo_spec import oci


def _push_blob(ref, data):
    digest = oci._digest(data)
    status, _, _ = oci._request("HEAD", ref.url("blobs", digest), ok=(200, 404))
    if status == 200:
        return digest
    _, headers, _ = oci._request("POST", ref.url("blobs", "uploads/"), data=b"", ok=(202,))
    location = urllib.parse.urljoin(ref.base, headers["Location"])
    location += ("&" if "?" in location else "?") + urllib.parse.urlencode({"digest": digest})
    oci._request("PUT", location, data=data, ok=(201,),
             headers={"Content-Type": "application/octet-stream"})
    return digest


def push(ref, document, signature, payloads):
    """Publish a tree. ``payloads`` are the bytes of each current upatch."""
    def layer(media_type, data):
        return {"mediaType": media_type, "digest": _push_blob(ref, data), "size": len(data)}

    layers = [layer(oci.TREE_TYPE, document)]
    if signature is not None:
        layers.append(layer(oci.SIG_TYPE, signature))
    layers += [layer(oci.UPATCH_TYPE, payload) for payload in payloads]
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": oci.MANIFEST_TYPE, "artifactType": oci.ARTIFACT_TYPE,
        "config": layer(oci.EMPTY_TYPE, b"{}"), "layers": layers,
    }, separators=(",", ":")).encode()
    oci._request("PUT", ref.url("manifests", ref.tag), data=manifest, ok=(201,),
             headers={"Content-Type": oci.MANIFEST_TYPE})
    return oci._digest(manifest)


def push_tree(tree_dir, reference, allow_unsigned=False):
    """Publish a tree directory to an OCI registry. Returns ``(digest,
    generation, number of upatches)``."""
    from pyshirudo_spec import tree as tree_mod
    from pyshirudo_op.errors import ForgeError

    def read(name):
        try:
            with open(os.path.join(tree_dir, name), "rb") as file:
                return file.read()
        except FileNotFoundError:
            return None

    document = read("tree.json")
    if document is None:
        raise ForgeError(f"no tree.json in {tree_dir}", "no_tree")
    signature = read("tree.json.sig")
    if signature is None and not allow_unsigned:
        raise ForgeError("the tree is not signed", "unsigned")
    tree = tree_mod.parse(document)
    payloads = [read(os.path.join("blobs", upatch.payload_sha256 + ".py"))
                for upatch in tree.desired().values()]
    digest = push(oci.Ref(reference), document, signature, payloads)
    return digest, tree.generation, len(payloads)


def fetch_tree(reference, out, keys=None):
    """Pull a tree from a registry into a directory, verifying it first when
    ``keys`` names a directory of trusted public keys. Returns its generation."""
    import hashlib

    from pyshirudo_spec import tree as tree_mod
    from pyshirudo_spec.errors import UpatchError
    from pyshirudo_spec.trust import MLDSAVerifier

    def write(path, data):
        temporary = f"{path}.tmp.{os.getpid()}"
        with open(temporary, "wb") as file:
            file.write(data)
        os.replace(temporary, path)

    source = oci.RegistrySource(reference)
    document, signature = source.read_tree()
    if document is None:
        raise UpatchError("nothing is published at that reference yet", "no_tree")
    if keys:
        MLDSAVerifier.from_dir(keys).verify(document, signature)
    tree = tree_mod.parse(document)
    os.makedirs(os.path.join(out, "blobs"), exist_ok=True)
    for upatch in tree.desired().values():
        blob = os.path.join(out, "blobs", upatch.payload_sha256 + ".py")
        if not os.path.exists(blob):
            data = source.read_blob(upatch.payload_sha256)
            if hashlib.sha256(data).hexdigest() != upatch.payload_sha256:
                raise UpatchError("a payload does not match its digest", "bad_payload")
            write(blob, data)
    if signature is not None:
        write(os.path.join(out, "tree.json.sig"), signature)
    write(os.path.join(out, "tree.json"), document)
    return tree.generation
