import hashlib
import json
import os
import subprocess

import pytest

import targets
from fake_registry import FakeRegistry
from depend_shirudo.application.engine import Engine
from depend_shirudo.errors import TrustError, UpatchBlocked
from depend_shirudo_spec import mldsa, oci
from depend_shirudo.infrastructure.source import LocalDirSource
from depend_shirudo_spec.trust import CONTEXT, MLDSAVerifier
from publishing import add_upatch
from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure import registry as registry_tools, signing

FIXTURE = json.load(open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "fixtures", "signed_tree.json")))
PUB = bytes.fromhex(FIXTURE["public_key"])
DOC = FIXTURE["document"].encode()
SIG = bytes.fromhex(FIXTURE["signature"])
PAYLOAD = FIXTURE["payload"].encode()


def _openssl_has_mldsa():
    try:
        out = subprocess.run(["openssl", "list", "-signature-algorithms"],
                             capture_output=True, text=True).stdout
        return "ML-DSA-87" in out
    except OSError:
        return False


needs_openssl = pytest.mark.skipif(not _openssl_has_mldsa(), reason="needs OpenSSL with ML-DSA-87")


class Events(list):
    def emit(self, event, **fields):
        self.append((event, fields))

    def named(self, event):
        return [f for e, f in self if e == event]


@pytest.fixture
def cleanup():
    engines = []
    yield engines
    for engine in engines:
        for inst in list(engine.applied.values()):
            inst.revert()


# -- ML-DSA-87 verifier ---------------------------------------------------

def test_fixture_signature_verifies():
    assert len(PUB) == mldsa.PUBLIC_KEY_BYTES and len(SIG) == mldsa.SIGNATURE_BYTES
    assert mldsa.verify(PUB, DOC, SIG, CONTEXT)


def test_signature_is_bound_to_message_key_and_context():
    assert not mldsa.verify(PUB, DOC + b" ", SIG, CONTEXT)
    assert not mldsa.verify(PUB, DOC, SIG, b"")
    assert not mldsa.verify(PUB, DOC, SIG, b"pyshirudo-tree-v2")
    other = bytearray(PUB)
    other[100] ^= 1
    assert not mldsa.verify(bytes(other), DOC, SIG, CONTEXT)


@pytest.mark.parametrize("offset", [0, 63, 64, 2000, 4543, 4544, 4600, 4626])
def test_any_flipped_signature_bit_is_rejected(offset):
    bad = bytearray(SIG)  # offsets cover c-tilde, z and the hint encoding
    bad[offset] ^= 0x04
    assert not mldsa.verify(PUB, DOC, bytes(bad), CONTEXT)


def test_malformed_inputs_are_rejected_not_raised():
    assert not mldsa.verify(PUB, DOC, SIG[:-1], CONTEXT)
    assert not mldsa.verify(PUB[:-1], DOC, SIG, CONTEXT)
    assert not mldsa.verify(PUB, DOC, b"\xff" * mldsa.SIGNATURE_BYTES, CONTEXT)
    assert not mldsa.verify(PUB, DOC, bytes(mldsa.SIGNATURE_BYTES), CONTEXT)
    assert not mldsa.verify(PUB, DOC, SIG, b"x" * 256)


# -- verifier in the engine -----------------------------------------------

def _fixture_dir(tmp_path, document=DOC, signature=SIG):
    d = tmp_path / "tree"
    (d / "blobs").mkdir(parents=True)
    (d / "tree.json").write_bytes(document)
    if signature is not None:
        (d / "tree.json.sig").write_bytes(signature)
    (d / "blobs" / (hashlib.sha256(PAYLOAD).hexdigest() + ".py")).write_bytes(PAYLOAD)
    return str(d)


def test_signed_tree_loads(tmp_path, cleanup):
    ev = Events()
    engine = Engine(LocalDirSource(_fixture_dir(tmp_path)), MLDSAVerifier([PUB]), emit=ev.emit)
    cleanup.append(engine)
    assert [u["id"] for u in engine.reconcile()["loaded"]] == ["neg"]
    assert ev.named("tree_accepted")[0]["signer"] == hashlib.sha256(PUB).hexdigest()
    with pytest.raises(UpatchBlocked):
        targets.plain(-1)


@pytest.mark.parametrize("case", ["edited", "unsigned", "wrong_key"])
def test_untrusted_tree_is_refused(tmp_path, cleanup, case):
    document, signature, key = DOC, SIG, PUB
    if case == "edited":
        document = DOC.replace(b'"neg"', b'"new"')
    elif case == "unsigned":
        signature = None
    else:
        key = bytes([PUB[0] ^ 1]) + PUB[1:]
    ev = Events()
    engine = Engine(LocalDirSource(_fixture_dir(tmp_path, document, signature)),
                    MLDSAVerifier([key]), emit=ev.emit)
    cleanup.append(engine)
    st = engine.reconcile()
    assert st["generation"] is None and st["loaded"] == []
    assert ev.named("tree_refused")[0]["category"] == "signature_rejected"
    assert targets.plain(-1) == -2


def test_verifier_needs_real_keys(tmp_path):
    with pytest.raises(TrustError):
        MLDSAVerifier([])
    with pytest.raises(TrustError):
        MLDSAVerifier([b"short"])
    (tmp_path / "a.pub").write_bytes(PUB)
    (tmp_path / "ignored.txt").write_bytes(b"x")
    assert list(MLDSAVerifier.from_dir(str(tmp_path)).keys) == [hashlib.sha256(PUB).hexdigest()]


# -- signing with OpenSSL -------------------------------------------------

@needs_openssl
def test_genkey_sign_roundtrip(tmp_path):
    key, pub, fp = signing.genkey(str(tmp_path / "keys"))
    assert oct(os.stat(key).st_mode & 0o777) == "0o600"
    public = open(pub, "rb").read()
    assert hashlib.sha256(public).hexdigest() == fp
    sig = signing.sign(b"some document", key)
    assert mldsa.verify(public, b"some document", sig, CONTEXT)
    assert not mldsa.verify(public, b"some document", sig)  # context is part of it
    with pytest.raises(TrustError):
        signing.genkey(str(tmp_path / "keys"))  # never overwrite a key


@needs_openssl
def test_signing_refuses_other_algorithms(tmp_path):
    key = tmp_path / "ed.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)], check=True)
    with pytest.raises(TrustError):
        signing.sign(b"doc", str(key))


# -- registry -------------------------------------------------------------

@pytest.fixture
def registry():
    r = FakeRegistry()
    yield r
    r.close()


def test_reference_parsing():
    r = oci.Ref("oci://ghcr.io/org/team/app:prod")
    assert (r.base, r.repository, r.tag) == ("https://ghcr.io", "org/team/app", "prod")
    r = oci.Ref("oci+http://localhost:5055/app")
    assert (r.base, r.repository, r.tag) == ("http://localhost:5055", "app", "stable")
    for bad in ("localhost/app", "oci://", "oci://host/UPPER", "http://host/app",
                "oci://host/app:tag/../x", "oci://user@host/app"):
        with pytest.raises(oci.OCIError):
            oci.Ref(bad)


def test_push_then_engine_reads_from_registry(tmp_path, registry, cleanup):
    registry_tools.push_tree(_fixture_dir(tmp_path), registry.ref())
    ev = Events()
    engine = Engine(oci.RegistrySource(registry.ref()), MLDSAVerifier([PUB]), emit=ev.emit)
    cleanup.append(engine)
    assert [u["id"] for u in engine.reconcile()["loaded"]] == ["neg"]
    engine.reconcile()  # unchanged manifest: nothing refetched, nothing reloaded
    assert len(ev.named("upatch_loaded")) == 1


def test_registry_cannot_swap_the_tree_or_a_payload(tmp_path, registry, cleanup):
    registry_tools.push_tree(_fixture_dir(tmp_path), registry.ref())

    # 1. The registry serves other bytes under a payload's digest.
    payload_digest = "sha256:" + hashlib.sha256(PAYLOAD).hexdigest()
    registry.blobs[payload_digest] = b"def plain(x):\n    return 'pwned'\n"
    ev = Events()
    engine = Engine(oci.RegistrySource(registry.ref()), MLDSAVerifier([PUB]), emit=ev.emit)
    cleanup.append(engine)
    st = engine.reconcile()
    assert st["loaded"] == [] and st["not_loaded"][0]["category"] == "digest_mismatch"
    assert targets.plain(2) == 4

    # 2. The registry publishes its own, unsigned tree under the tag.
    evil = tmp_path / "evil"
    (evil / "blobs").mkdir(parents=True)
    add_upatch(str(evil), "evil", "targets:plain", "def plain(x):\n    return 0\n")
    registry_tools.push_tree(str(evil), registry.ref(), allow_unsigned=True)
    ev2 = Events()
    engine2 = Engine(oci.RegistrySource(registry.ref()), MLDSAVerifier([PUB]), emit=ev2.emit)
    cleanup.append(engine2)
    assert engine2.reconcile()["generation"] is None
    assert ev2.named("tree_refused")[0]["category"] == "signature_rejected"
    assert targets.plain(2) == 4


def test_push_refuses_an_unsigned_tree_by_default(tmp_path, registry):
    with pytest.raises(ForgeError, match="not signed"):
        registry_tools.push_tree(_fixture_dir(tmp_path, signature=None), registry.ref())
    assert registry.manifests == {}


def test_fetch_writes_a_directory_the_engine_accepts(tmp_path, registry, cleanup):
    registry_tools.push_tree(_fixture_dir(tmp_path), registry.ref())
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "op.pub").write_bytes(PUB)
    out = str(tmp_path / "out")
    assert registry_tools.fetch_tree(registry.ref(), out, keys=str(keys)) >= 1
    engine = Engine(LocalDirSource(out), MLDSAVerifier.from_dir(str(keys)), emit=Events().emit)
    cleanup.append(engine)
    assert [u["id"] for u in engine.reconcile()["loaded"]] == ["neg"]


def test_fetch_refuses_what_it_cannot_verify(tmp_path, registry):
    registry_tools.push_tree(_fixture_dir(tmp_path), registry.ref())
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "other.pub").write_bytes(bytes([PUB[0] ^ 1]) + PUB[1:])
    out = str(tmp_path / "out")
    with pytest.raises(TrustError) as refused:
        registry_tools.fetch_tree(registry.ref(), out, keys=str(keys))
    assert refused.value.category == "signature_rejected"
    assert not os.path.exists(os.path.join(out, "tree.json"))


def test_unreachable_registry_is_reported_and_keeps_state(cleanup):
    ev = Events()
    engine = Engine(oci.RegistrySource("oci+http://127.0.0.1:1/app"), MLDSAVerifier([PUB]),
                    emit=ev.emit)
    cleanup.append(engine)
    assert engine.reconcile()["generation"] is None
    assert ev.named("tree_refused")[0]["category"] == "registry_error"


def test_empty_registry_tag_is_not_an_error(registry, cleanup):
    ev = Events()
    engine = Engine(oci.RegistrySource(registry.ref()), MLDSAVerifier([PUB]), emit=ev.emit)
    cleanup.append(engine)
    assert engine.reconcile()["generation"] is None
    assert ev == []


def test_trusted_keys_can_come_from_text(tmp_path):
    """For platforms where a secret is an environment variable, not a file."""
    import base64

    key, pub, fp = signing.genkey(str(tmp_path / "k"))
    raw = open(pub, "rb").read()
    document = b'{"x": 1}'
    signature = signing.sign(document, key)
    for text in (base64.b64encode(raw).decode(), raw.hex(),
                 "  " + base64.b64encode(raw).decode() + " ,\n"):
        assert MLDSAVerifier.from_text(text).verify(document, signature) == fp
    with pytest.raises(TrustError):
        MLDSAVerifier.from_text("not-a-key")
    with pytest.raises(TrustError):
        MLDSAVerifier.from_text("")


def test_a_key_list_travels_with_the_tree_through_a_registry(tmp_path, registry, cleanup):
    from depend_shirudo_op.application.keyring import Keyring

    ring, tree = Keyring(str(tmp_path)), str(tmp_path / "tree")
    ring.create()
    add_upatch(tree, "neg", "targets:plain", PAYLOAD.decode(), key=ring.key)
    ring.settle(tree)
    registry_tools.push_tree(tree, registry.ref())
    engine = Engine(oci.RegistrySource(registry.ref()), MLDSAVerifier([ring.pinned()]), emit=Events().emit)
    cleanup.append(engine)
    assert [u["id"] for u in engine.reconcile()["loaded"]] == ["neg"] and engine.verifier.epoch == 1
    ring.replace(tree)
    registry_tools.push_tree(tree, registry.ref())
    assert [u["id"] for u in engine.reconcile()["loaded"]] == ["neg"] and engine.verifier.epoch == 2
    out = str(tmp_path / "out")
    registry_tools.fetch_tree(registry.ref(), out, keys=ring.trusted)
    assert sorted(name for name in os.listdir(out) if name.startswith("keys")) == ["keys.json", "keys.json.sig"]
