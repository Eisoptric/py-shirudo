"""Offline tests for the embeddable Python slot and the R1 protocol."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
import os
from pathlib import Path
import subprocess
import sys
import threading
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "target" / "src"))
from depend_shirudo.domain.guard_slot import Decision, GuardBlocked, GuardSlot


class SlotTests(unittest.TestCase):
    def test_bound_entry_tracks_updates_and_old_pin_keeps_its_snapshot(self):
        events = []
        slot = GuardSlot(on_decision=events.append)
        entry = slot.call
        values = []

        def original(label, *, original):
            values.append(label)
            return original

        answer = object()
        self.assertIs(entry("Demo", original, label=1, original=answer), answer)
        old = slot.apply(1, "observe", 4, "D")
        slot.apply(2, "enforce", 4, "D")
        with self.assertRaises(GuardBlocked) as refused:
            entry("Demo", original, label=2, original=answer)
        self.assertEqual(refused.exception.event, Decision(2, "enforce", "blocked"))
        self.assertNotIn("Demo", str(refused.exception))
        self.assertIs(old.call("Demo", original, label=3, original=answer), answer)
        self.assertIs(entry("demo", original, label=4, original=answer), answer)
        slot.apply(3, "off", 0, "-")
        self.assertIs(entry("Demo", original, label=5, original=answer), answer)
        self.assertEqual(values, [1, 3, 4, 5])
        self.assertEqual(events, [
            Decision(0, "off", "pass"), Decision(2, "enforce", "blocked"),
            Decision(1, "observe", "would_block"), Decision(2, "enforce", "pass"),
            Decision(3, "off", "pass"),
        ])
        with self.assertRaises(FrozenInstanceError):
            old.prefix = "attempt"
        with self.assertRaises(FrozenInstanceError):
            events[0].generation = 9

    def test_bad_and_stale_rules_preserve_snapshot(self):
        slot = GuardSlot()
        current = slot.apply(1, "enforce", 4096, "ABCDEFGHIJKLMNOP")
        for args in [(0, "off", 0, "-"), (1, "off", 0, "-"), (2147483648, "off", 0, "-"),
                     (True, "off", 0, "-"), (2.0, "off", 0, "-"), (2, "off", False, "-"),
                     (2, "off", 0, "A"), (2, "off", 1, "-"), (2, "unknown", 1, "A"),
                     (2, "observe", 0, "A"), (2, "observe", True, "A"), (2, "enforce", 4097, "A"),
                     (2, "observe", 2, ""), (2, "enforce", 2, "ü"), (2, "observe", 2, "AB1"),
                     (2, "enforce", 2, "A" * 17), (2, "enforce", 2, None)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                slot.apply(*args)
            self.assertIs(slot.pin(), current)
        self.assertEqual(slot.apply(2147483647, "off", 0, "-").generation, 2147483647)

    def test_observation_preserves_original_exceptions_and_never_retries(self):
        attempts = []
        failure = RuntimeError("original")

        def original(arg):
            attempts.append(arg)
            raise failure

        def unavailable(event):
            raise OSError

        slot = GuardSlot(on_decision=unavailable)
        slot.apply(1, "observe", 3, "A")
        arg = {"notes": ["unchanged"]}
        with self.assertRaises(RuntimeError) as error:
            slot.call("A", original, arg)
        self.assertIs(error.exception, failure)
        slot.apply(2, "enforce", 3, "A")
        with self.assertRaises(GuardBlocked):
            slot.call("A", original, arg)
        self.assertEqual(attempts, [{"notes": ["unchanged"]}])
        self.assertIs(attempts[0], arg)

    def test_update_during_foreground_call_does_not_wait_for_original(self):
        started, release = threading.Event(), threading.Event()
        events = []
        slot = GuardSlot(on_decision=events.append)
        slot.apply(1, "observe", 10, "A")

        def original():
            started.set()
            release.wait()
            return "first"

        with ThreadPoolExecutor(max_workers=2) as pool:
            active = pool.submit(slot.call, "A", original)
            try:
                self.assertTrue(started.wait(5))
                pool.submit(slot.apply, 2, "enforce", 10, "A").result(timeout=5)
                with self.assertRaises(GuardBlocked):
                    slot.call("A", original)
            finally:
                release.set()
            self.assertEqual(active.result(timeout=5), "first")
        self.assertEqual(events, [Decision(1, "observe", "would_block"),
                                  Decision(2, "enforce", "blocked")])

    def test_concurrent_publishers_cannot_replace_each_other_at_same_generation(self):
        slot = GuardSlot()
        start = threading.Barrier(8)

        def publish(index):
            start.wait(timeout=5)
            try:
                return slot.apply(1, "observe", index + 1, chr(ord("a") + index))
            except ValueError:
                return None

        with ThreadPoolExecutor(max_workers=8) as pool:
            updates = list(pool.map(publish, range(8)))
        self.assertEqual([s for s in updates if s is not None], [slot.pin()])
        self.assertEqual(updates[slot.pin().limit-1].prefix, slot.pin().prefix)

    def test_fixture_sequences_bad_input_and_preserves_existing_pin(self):
        steps = [
            ("STATE", "STATE 0 off"), ("APPLY 01 observe 1 A", "ERROR"),
            ("APPLY 1 observe 4 A", "OK 1"), ("BEGIN pin A", "PIN 1"),
            ("BEGIN pin B", "ERROR"), ("BEGIN bad-id B", "ERROR"),
            ("BEGIN x  C", "ERROR"), ("BEGIN x a\tb", "ERROR"),
            ("APPLY 2 enforce +4 A", "ERROR"), ("APPLY 2 enforce 4 A", "OK 2"),
            ("STATE", "STATE 2 enforce"), ("CALL A", "RESULT 2 blocked 0"),
            ("END pin", "RESULT 1 would_block 1"), ("END pin", "ERROR"),
            ("CALL x貓", "RESULT 2 pass 1"), ("CALL xy貓", "RESULT 2 blocked 0"),
            ("CALL  😀", "ERROR"), ("CALL 😀", "RESULT 2 pass 1"),
            ("CALL 😀x", "RESULT 2 blocked 0"), ("CALL ", "ERROR"),
            ("APPLY 3 off 0 -", "OK 3"), ("CALL A", "RESULT 3 pass 1"),
            ("STATE", "STATE 3 off"), ("QUIT", "BYE"),
        ]
        commands = b"CALL \xff\n" + "".join(s+"\n" for s,_ in steps).encode()
        result = subprocess.run([str(HERE/"run.sh")], input=commands, capture_output=True,
                                check=True, cwd=HERE.parents[1], timeout=10,
                                env=dict(os.environ, PYTHON=sys.executable))
        self.assertEqual(result.stdout.decode().splitlines(), ["ERROR"] + [a for _,a in steps])
        self.assertEqual(result.stderr, b"")


class AsyncSlotTests(unittest.IsolatedAsyncioTestCase):
    async def test_snapshot_is_pinned_before_await_even_if_scheduled_later(self):
        events, calls = [], []
        slot = GuardSlot(on_decision=events.append)
        entry = slot.acall
        expected = object()

        async def original():
            calls.append(1)
            await asyncio.sleep(0)
            return expected

        slot.apply(1, "observe", 1, "A")
        old = entry("A", original)
        slot.apply(2, "enforce", 1, "A")
        with self.assertRaises(GuardBlocked):
            await entry("A", original)
        self.assertIs(await old, expected)
        self.assertEqual(calls, [1])
        self.assertEqual(events, [Decision(2, "enforce", "blocked"),
                                  Decision(1, "observe", "would_block")])

    async def test_awaited_call_keeps_its_exception(self):
        events, calls = [], []
        slot = GuardSlot(on_decision=events.append)
        started, resume = asyncio.Event(), asyncio.Event()
        error = LookupError("original")

        async def original():
            calls.append(1)
            started.set()
            await resume.wait()
            raise error

        slot.apply(1, "observe", 1, "A")
        active = asyncio.create_task(slot.acall("A", original))
        await asyncio.wait_for(started.wait(), 5)
        slot.apply(2, "enforce", 1, "A")
        resume.set()
        with self.assertRaises(LookupError) as failure:
            await active
        self.assertIs(error, failure.exception)
        self.assertEqual(calls, [1])
        self.assertEqual(events, [Decision(1, "observe", "would_block")])

    async def test_cancellation_propagates_without_retry(self):
        slot = GuardSlot()
        started = asyncio.Event()
        calls = []

        async def original():
            calls.append(1)
            started.set()
            await asyncio.Event().wait()

        task = asyncio.create_task(slot.acall("ignored", original))
        await asyncio.wait_for(started.wait(), 5)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(calls, [1])


if __name__ == "__main__":
    unittest.main()
