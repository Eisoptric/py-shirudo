"""Replacing the signing key: what a running process, a new one and one that restarted accept."""

import json
import os
import shutil

import pytest

import targets
from publishing import add_upatch
from depend_shirudo.application.engine import Engine
from depend_shirudo.errors import UpatchBlocked
from depend_shirudo.infrastructure.source import LocalDirSource
from depend_shirudo.infrastructure.state import EpochFile
from depend_shirudo_op.application import publish
from depend_shirudo_op.application.keyring import Keyring
from depend_shirudo_op.infrastructure import signing
from depend_shirudo_spec import trust
from depend_shirudo_spec.errors import TrustError
from depend_shirudo_spec.trust import MLDSAVerifier

GUARD = "def plain(x):\n    if x < 0:\n        raise Blocked('negative')\n    return original(x)\n"


class Lab:
    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.tree = str(tmp_path / "tree")
        os.makedirs(self.tree)
        self.ring = Keyring(str(tmp_path))
        self.engines, self.events = [], []

    def new(self):
        self.ring.create()
        self.ring.settle(self.tree)
        return self

    def older(self):
        """An installation with one key, which targets trust directly."""
        _, pub, _ = signing.genkey(self.ring.directory)
        os.makedirs(self.ring.trusted)
        shutil.move(pub, self.ring.trusted)
        return self

    def add(self, upatch_id="neg", mode="enforce", key=None):
        add_upatch(self.tree, upatch_id, "targets:plain", GUARD, mode=mode, key=key or self.ring.key)

    def process(self, min_epoch=0, epochs=None):
        verifier = MLDSAVerifier([self.ring.pinned()], min_epoch)
        engine = Engine(LocalDirSource(self.tree), verifier, epochs=epochs,
                        emit=lambda event, **fields: self.events.append((event, fields)))
        self.engines.append(engine)
        return engine

    def refused(self, event="tree_refused"):
        return [fields["category"] for name, fields in self.events if name == event]


@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path)
    yield lab
    for engine in reversed(lab.engines):      # a later one may sit on top of an earlier
        for installed in list(engine.applied.values()):
            installed.revert()


def blocked():
    try:
        targets.plain(-1)
    except UpatchBlocked:
        return True
    return False


@pytest.mark.parametrize("kind", ["new", "older"])
def test_a_running_process_moves_to_the_new_key_and_keeps_its_upatches(lab, kind):
    getattr(lab, kind)()
    lab.add()
    running = lab.process()
    running.reconcile()
    before, installed = signing.public_key(lab.ring.key), running.applied["neg"]
    epoch = lab.ring.replace(lab.tree)
    assert signing.public_key(lab.ring.key) != before
    assert blocked()
    status = running.reconcile()
    assert running.applied["neg"] is installed and blocked()          # never unloaded
    assert running.verifier.epoch == epoch and status["generation"] == 1
    lab.add("second", mode="observe")                                 # signed by the new key
    assert running.reconcile()["generation"] == 2
    assert lab.process().reconcile()["generation"] == 2               # and one that starts now


def test_a_tree_signed_by_the_old_key_is_refused_whatever_its_number(lab):
    lab.new()
    lab.add()
    old = str(lab.tmp / "stolen.pem")
    shutil.copy(lab.ring.key, old)
    running = lab.process()
    running.reconcile()
    # The thief gets a tree with a high number in, before the key is replaced ...
    tree = publish.load_tree(lab.tree, None)
    good = [open(os.path.join(lab.tree, name), "rb").read() for name in ("tree.json", "tree.json.sig")]
    tree.generation = 5000
    publish.write_signed(lab.tree, tree.dumps(), old)
    assert running.reconcile()["generation"] == 5000
    for name, data in zip(("tree.json", "tree.json.sig"), good):
        open(os.path.join(lab.tree, name), "wb").write(data)
    lab.ring.replace(lab.tree)
    # ... which does not keep the process from the real one afterwards,
    assert running.reconcile()["generation"] == 1
    # ... and nothing the old key signs is taken any more.
    tree.generation = 6000
    publish.write_signed(lab.tree, tree.dumps(), old)
    assert running.reconcile()["generation"] == 1
    assert lab.refused()[-1] == "signature_rejected"
    assert lab.process().reconcile()["generation"] is None


def test_an_older_key_list_is_refused(lab):
    lab.new()
    first = {name: open(os.path.join(lab.tree, name), "rb").read() for name in ("keys.json", "keys.json.sig")}
    lab.add()
    lab.ring.replace(lab.tree)
    running = lab.process()
    running.reconcile()
    for name, data in first.items():
        open(os.path.join(lab.tree, name), "wb").write(data)
    running.reconcile()
    assert lab.refused("keys_refused") == ["keys_rollback"] and running.verifier.epoch == 2


def test_a_restarted_process_does_not_go_back(lab):
    lab.new()
    lab.add()
    old = {name: open(os.path.join(lab.tree, name), "rb").read()
           for name in ("keys.json", "keys.json.sig", "tree.json", "tree.json.sig")}
    state = str(lab.tmp)
    pinned = MLDSAVerifier([lab.ring.pinned()]).keys
    lab.ring.replace(lab.tree)
    lab.process(epochs=EpochFile(state, pinned)).reconcile()
    # Whoever serves the tree now serves what was there before the replacement.
    for name, data in old.items():
        open(os.path.join(lab.tree, name), "wb").write(data)
    assert EpochFile(state, pinned).read() == 2
    for remembered in (EpochFile(state, pinned).read(), 2):           # the state directory, or the new settings
        assert lab.process(min_epoch=remembered).reconcile()["generation"] is None
    assert "keys_rollback" in lab.refused("keys_refused") and "keys_missing" in lab.refused()
    # Without either it has nothing to go by. docs/security.md says so.
    assert lab.process().reconcile()["generation"] == 1


def test_the_signing_key_cannot_make_a_key_list(lab):
    lab.new()
    running = lab.process()
    running.reconcile()
    document = trust.dump_keys(9, [signing.public_key(lab.ring.key)])
    for context in (trust.KEYS_CONTEXT, trust.CONTEXT):
        with pytest.raises(TrustError):
            running.verifier.take_keys(document, signing.sign(document, lab.ring.key, context))
    # Nor does the root key's signature on a list pass for one on a tree, or the other way round.
    with pytest.raises(TrustError):
        running.verifier.take_keys(document, signing.sign(document, lab.ring.root))
    lab.add(key=lab.ring.root)
    assert running.reconcile()["generation"] is None


def test_replacing_needs_the_root_key(lab):
    lab.new()
    lab.add()
    away = lab.tmp / "usb.pem"
    shutil.move(lab.ring.root, away)
    assert not lab.ring.state()["can_replace"]
    with pytest.raises(TrustError, match="root key is not on this machine"):
        lab.ring.replace(lab.tree)
    assert Keyring(str(lab.tmp), root_key=str(away)).replace(lab.tree) == 2
    signing.genkey(str(lab.tmp / "other"), "root_key.pem")
    with pytest.raises(TrustError, match="not the root key"):
        Keyring(str(lab.tmp), root_key=str(lab.tmp / "other" / "root_key.pem")).replace(lab.tree)


@pytest.mark.parametrize("step", range(9))
def test_a_replacement_that_is_cut_short_is_finished_at_the_next_start(lab, monkeypatch, step):
    """Stop after each file that is put in place."""
    lab.new()
    lab.add()
    running = lab.process()
    running.reconcile()
    real, left = publish.write_atomic, [step]

    def write(path, data):
        if left[0] == 0:
            raise KeyboardInterrupt
        left[0] -= 1
        real(path, data)

    monkeypatch.setattr(publish, "write_atomic", write)
    try:
        lab.ring.replace(lab.tree)
        assert step == 8            # enough steps to get to the end
    except KeyboardInterrupt:
        pass
    monkeypatch.setattr(publish, "write_atomic", real)
    running.reconcile()
    assert blocked()
    Keyring(str(lab.tmp)).settle(lab.tree)
    status = running.reconcile()
    assert blocked() and status["generation"] == 1
    lab.add("second", mode="observe")
    assert running.reconcile()["generation"] == 2 and lab.process().reconcile()["generation"] == 2


@pytest.mark.parametrize("change", [{"epoch": 0}, {"epoch": True}, {"epoch": "2"}, {"signers": []},
                                    {"signers": ["AAAA"]}, {"signers": "x"}, {"schema": 2}, {"more": 1}])
def test_the_key_list_is_read_strictly(change):
    good = json.loads(trust.dump_keys(1, [bytes(trust.PUBLIC_KEY_BYTES)]))
    assert trust.parse_keys(json.dumps(good).encode())[0] == 1
    with pytest.raises(TrustError):
        trust.parse_keys(json.dumps({**good, **change}).encode())
