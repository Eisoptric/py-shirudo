"""Exercise a verified slot with a local verifier double and no signing keys."""

import base64
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / source / "src") for source in ("target", "spec")]

from depend_shirudo.application.guard_feed import GuardFeed
from depend_shirudo.domain.guard_slot import GuardBlocked, GuardSlot
from depend_shirudo_spec import adapter
from depend_shirudo_spec.errors import TreeError, TrustError
from depend_shirudo_spec.trust import RejectAll, UnsignedVerifier

SCOPE = dict(service="recommendation", runtime="cpython", target="catalog.label",
             build_sha256="1" * 64)


class RecordingVerifier:
    def __init__(self):
        self.checked = []

    def verify(self, document, signature):
        self.checked.append((document, signature))
        if signature != b"test-value":
            raise TrustError("fixture rejected")


def encoded(value):
    return base64.b64encode(value).decode("ascii")


def envelope(generation, mode="enforce", signature=b"test-value", **scope):
    payload = adapter.policy_bytes(0, "-") if mode == "off" else adapter.policy_bytes(4, "Test")
    manifest = adapter.manifest_bytes(generation=generation, mode=mode, payload=payload,
                                      **{**SCOPE, **scope})
    return json.dumps(dict(manifest=encoded(manifest), signature=encoded(signature),
                           payload=encoded(payload))).encode()


class FeedTests(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.state = Path(home.name) / "state"
        self.incoming = Path(home.name) / "incoming.json"
        self.verifier = RecordingVerifier()
        self.slot = GuardSlot()
        self.feed = GuardFeed(self.slot, self.verifier, **SCOPE, state_dir=self.state)

    def test_poll_replace_and_withdrawal(self):
        self.assertIsNone(self.feed.refresh(self.incoming))
        first = envelope(1, "observe")
        self.incoming.write_bytes(first)
        update = self.feed.refresh(self.incoming)
        self.assertEqual(self.verifier.checked, [adapter.decode_envelope(first)[:2]])
        self.assertEqual(update.mode, "observe")
        old = self.slot.pin()
        self.assertIsNone(self.feed.refresh(self.incoming))
        self.assertEqual(len(self.verifier.checked), 1)
        self.incoming.write_bytes(envelope(2))
        self.assertEqual(self.feed.refresh(self.incoming).generation, 2)
        self.incoming.unlink()
        self.assertIsNone(self.feed.refresh(self.incoming))
        self.assertEqual(old.call("Test", int, "1"), 1)
        with self.assertRaises(GuardBlocked):
            self.slot.call("Test", int, "2")
        self.feed.apply(envelope(3, "off"))
        self.assertEqual(self.slot.call("Test", int, "3"), 3)

    def test_stale_tampered_or_wrong_scope_never_replaces_good_data(self):
        first = envelope(9)
        self.feed.apply(first)
        good = self.slot.pin()
        tampered = json.loads(envelope(10))
        tampered["payload"] = encoded(adapter.policy_bytes(12, "Other"))
        for bad, error in [
            (b"{", TreeError), (b"null", TreeError), (first, TreeError),
            (envelope(8, "off"), TreeError),
            (envelope(10, signature=b"unexpected"), TrustError),
            (envelope(10, target="catalog.other"), TreeError),
            (envelope(10, runtime="node"), TreeError),
            (envelope(10, service="otel-recommendation"), TreeError),
            (envelope(10, build_sha256="2"*64), TreeError),
            (json.dumps(tampered).encode(), TreeError),
        ]:
            with self.subTest(error=error), self.assertRaises(error):
                self.feed.apply(bad)
            self.assertIs(self.slot.pin(), good)
            self.assertEqual((self.state / "guard-r1.json").read_bytes(), first)
        self.incoming.write_bytes(b"x" * (adapter.MAX_ENVELOPE_BYTES + 1))
        with self.assertRaises(TreeError):
            self.feed.refresh(self.incoming)
        self.assertIs(self.slot.pin(), good)

    def test_no_accidental_unsigned_writes_or_wrong_runtime(self):
        for verifier in (None, UnsignedVerifier(), object()):
            with self.assertRaises(TrustError):
                GuardFeed(GuardSlot(), verifier, **SCOPE)
        with self.assertRaises(RuntimeError):
            self.slot.apply(2, "off", 0, "-")
        with self.assertRaises(RuntimeError):
            GuardFeed(self.slot, self.verifier, **SCOPE)
        with self.assertRaises(ValueError):
            GuardFeed(GuardSlot(), self.verifier, **{**SCOPE, "runtime": "jvm"})

    def test_reverify_on_restart_preserves_withdrawal_floor(self):
        self.feed.apply(envelope(1))
        retired = envelope(3, "off")
        self.feed.apply(retired)
        fresh = GuardSlot()
        restored = GuardFeed(fresh, self.verifier, **SCOPE, state_dir=self.state)
        self.assertEqual(self.verifier.checked[-1], adapter.decode_envelope(retired)[:2])
        self.assertEqual(len(self.verifier.checked), 3)
        self.assertEqual(fresh.pin().generation, 3)
        self.assertEqual(fresh.pin().mode, "off")
        with self.assertRaises(TreeError):
            restored.apply(envelope(2))
        with self.assertRaises(TrustError):
            GuardFeed(GuardSlot(), RejectAll(), **SCOPE, state_dir=self.state)
        (self.state / "guard-r1.json").write_bytes(b"invalid")
        with self.assertRaises(TreeError):
            GuardFeed(GuardSlot(), self.verifier, **SCOPE, state_dir=self.state)

    def test_write_failure_retains_last_snapshot(self):
        first = envelope(1)
        self.feed.apply(first)
        old = self.slot.pin()
        with patch("depend_shirudo.application.guard_feed.os.replace", side_effect=OSError):
            with self.assertRaises(OSError):
                self.feed.apply(envelope(2, "off"))
        self.assertIs(self.slot.pin(), old)
        self.assertEqual((self.state / "guard-r1.json").read_bytes(), first)
        self.assertEqual(self.feed.apply(envelope(2, "off")).generation, 2)

    def test_second_writer_cannot_overwrite_a_newer_checkpoint(self):
        other = GuardSlot()
        competing = GuardFeed(other, self.verifier, **SCOPE, state_dir=self.state)
        first = envelope(9)
        self.feed.apply(first)
        with self.assertRaises(TreeError) as error:
            competing.apply(envelope(3, "off"))
        self.assertEqual(error.exception.category, "adapter_state_changed")
        self.assertEqual(other.pin().generation, 0)
        self.assertEqual((self.state / "guard-r1.json").read_bytes(), first)

    def test_calls_continue_during_checkpoint(self):
        started, release = threading.Event(), threading.Event()

        def slow_save(*args):
            started.set()
            release.wait()

        with patch("depend_shirudo.application.guard_feed._save", side_effect=slow_save):
            with ThreadPoolExecutor(max_workers=2) as pool:
                update = pool.submit(self.feed.apply, envelope(1))
                try:
                    self.assertTrue(started.wait(5))
                    self.assertEqual(pool.submit(self.slot.call, "Test", int, "7").result(5), 7)
                finally:
                    release.set()
                update.result(5)
        with self.assertRaises(GuardBlocked):
            self.slot.call("Test", int, "7")


if __name__ == "__main__":
    unittest.main()
