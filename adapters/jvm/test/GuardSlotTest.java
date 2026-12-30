import dev.dependshirudo.runtime.GuardSlot;
import dev.dependshirudo.runtime.GuardSlot.Mode;
import dev.dependshirudo.runtime.GuardSlot.Verdict;

import java.io.IOException;
import java.util.ArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Exercises the typed call path without the line protocol. */
public final class GuardSlotTest {
    private static void check(boolean condition) {
        if (!condition) throw new AssertionError();
    }

    private static void invalid(GuardSlot slot, int gen, Mode mode, int limit, String prefix) {
        var prior = slot.pin();
        try {
            slot.apply(gen, mode, limit, prefix);
            throw new AssertionError("Invalid policy accepted");
        } catch (IllegalArgumentException expected) {
            check(slot.pin() == prior);
        }
    }

    private static void policy() throws IOException {
        GuardSlot slot = new GuardSlot();
        check(slot.pin().generation() == 0 && slot.pin().mode() == Mode.OFF);
        invalid(slot, 0, Mode.OFF, 0, "-");
        invalid(slot, -1, Mode.OBSERVE, 5, "A");
        invalid(slot, 1, null, 5, "A");
        invalid(slot, 1, Mode.OFF, 1, "-");
        invalid(slot, 1, Mode.OFF, 0, "B");
        invalid(slot, 1, Mode.OBSERVE, 0, "A");
        invalid(slot, 1, Mode.ENFORCE, 4097, "A");
        for (String p : new String[]{"", null, "π", "a-", "1", "a".repeat(17)}) {
            invalid(slot, 1, Mode.OBSERVE, 1, p);
        }
        slot.apply(1, Mode.OBSERVE, 4, "Tag");
        invalid(slot, 1, Mode.ENFORCE, 1, "A");
        check(slot.pin().evaluate("tag").verdict() == Verdict.PASS);
        check(slot.pin().evaluate("Tag").verdict() == Verdict.WOULD_BLOCK);
        check(slot.pin().evaluate("🍏").verdict() == Verdict.PASS);
        check(slot.pin().evaluate("🍏a").verdict() == Verdict.WOULD_BLOCK);
        check(slot.pin().evaluate("新竹").verdict() == Verdict.WOULD_BLOCK);
        Object product = new Object();
        AtomicInteger calls = new AtomicInteger();
        var observed = slot.pin().evaluate("Tag");
        var result = observed.invoke(() -> {
            calls.incrementAndGet();
            return product;
        });
        check(calls.get() == 1 && result == product);
        IOException original = new IOException();
        try {
            observed.invoke(() -> { calls.incrementAndGet(); throw original; });
            throw new AssertionError("Original exception lost");
        } catch (IOException caught) {
            check(caught == original && calls.get() == 2);
        }
        slot.apply(2, Mode.ENFORCE, 4, "Tag");
        var enforced = slot.pin().evaluate("Tag");
        check(enforced.verdict() == Verdict.BLOCKED);
        try {
            enforced.invoke(calls::incrementAndGet);
            throw new AssertionError("Refusal lost");
        } catch (GuardSlot.Refusal refused) {
            check(refused.generation() == 2 && calls.get() == 2);
        }
        check(slot.pin().evaluate("ok").invoke(() -> product) == product);
        slot.apply(3, Mode.OFF, 0, "-");
        check(slot.pin().evaluate("Tag").verdict() == Verdict.PASS);
        invalid(slot, 2, Mode.OBSERVE, 1, "A");
        slot.apply(Integer.MAX_VALUE, Mode.ENFORCE, 4096, "A".repeat(16));
        invalid(slot, Integer.MAX_VALUE, Mode.OFF, 0, "-");
    }

    private static void inFlight() throws Exception {
        GuardSlot slot = new GuardSlot();
        slot.apply(1, Mode.OBSERVE, 4, "Tag");
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch resume = new CountDownLatch(1);
        var executor = Executors.newFixedThreadPool(2);
        try {
            var work = executor.submit(() -> {
                var decision = slot.pin().evaluate("Tag");
                return decision.invoke(() -> {
                    entered.countDown();
                    check(resume.await(10, TimeUnit.SECONDS));
                    return decision;
                });
            });
            check(entered.await(10, TimeUnit.SECONDS));
            var swap = executor.submit(() -> slot.apply(2, Mode.ENFORCE, 4, "Tag"));
            swap.get(10, TimeUnit.SECONDS);
            check(slot.pin().evaluate("Tag").verdict() == Verdict.BLOCKED);
            resume.countDown();
            var before = work.get(10, TimeUnit.SECONDS);
            check(before.generation() == 1 && before.verdict() == Verdict.WOULD_BLOCK);
        } finally {
            resume.countDown();
            executor.shutdownNow();
        }
    }

    private static void writers() throws Exception {
        var slot = new GuardSlot();
        var gate = new CountDownLatch(1);
        var pool = Executors.newFixedThreadPool(4);
        var tasks = new ArrayList<Future<?>>();
        try {
            for (int index = 0; index < 4; index++) {
                int start = index + 1;
                tasks.add(pool.submit(() -> {
                    gate.await();
                    for (int i = start; i <= 4000; i += 4) {
                        boolean odd = (i & 1) == 1;
                        try {
                            slot.apply(i, odd ? Mode.OBSERVE : Mode.ENFORCE,
                                       odd ? 2 : 3, odd ? "A" : "ZZZ");
                        } catch (IllegalArgumentException stale) {
                            check(slot.pin().generation() > i);
                        }
                        var now = slot.pin();
                        check(now.generation() >= i);
                        boolean observed = (now.generation() & 1) == 1;
                        check(now.mode() == (observed ? Mode.OBSERVE : Mode.ENFORCE));
                        check(now.evaluate("ABC").verdict() == (observed ? Verdict.WOULD_BLOCK : Verdict.PASS));
                        check(now.evaluate("ZZZ").verdict() == (observed ? Verdict.WOULD_BLOCK : Verdict.BLOCKED));
                    }
                    return null;
                }));
            }
            gate.countDown();
            for (var task : tasks) task.get(10, TimeUnit.SECONDS);
            check(slot.pin().generation() == 4000);
        } finally {
            pool.shutdownNow();
        }
    }

    public static void main(String[] args) throws Exception {
        policy();
        inFlight();
        writers();
        System.out.println("JVM " + Runtime.version() + " guard, in-flight and concurrent writers passed");
    }
}
