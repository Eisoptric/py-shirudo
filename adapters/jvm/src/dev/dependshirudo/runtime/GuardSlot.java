package dev.dependshirudo.runtime;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;

/**
 * One explicitly registered method entry. The publisher supplies authenticated,
 * scoped data. This class never loads code or interprets network input.
 */
public final class GuardSlot {
    public enum Mode { OFF, OBSERVE, ENFORCE }
    public enum Verdict { PASS, WOULD_BLOCK, BLOCKED }

    @FunctionalInterface
    public interface Original<T, E extends Throwable> {
        T call() throws E;
    }

    /** Dedicated refusal with no argument values. Original exceptions pass through unchanged. */
    public static final class Refusal extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final int generation;

        private Refusal(int generation) {
            super("Label declined by guard");
            this.generation = generation;
        }

        public int generation() { return generation; }
    }

    /** Metadata can be recorded before calling an operation that might throw. */
    public record Decision(int generation, Verdict verdict) {
        public Decision {
            Objects.requireNonNull(verdict);
        }

        public <T, E extends Throwable> T invoke(Original<T, E> original) throws E {
            if (verdict == Verdict.BLOCKED) throw new Refusal(generation);
            return original.call();
        }
    }

    /** Safe to retain across asynchronous continuations. Only a slot can construct it. */
    public static final class Snapshot {
        private final int generation;
        private final Mode mode;
        private final int limit;
        private final String prefix;

        private Snapshot(int generation, Mode mode, int limit, String prefix) {
            this.generation = generation;
            this.mode = mode;
            this.limit = limit;
            this.prefix = prefix;
        }

        public int generation() { return generation; }
        public Mode mode() { return mode; }

        public Decision evaluate(String label) {
            Objects.requireNonNull(label);
            Verdict verdict = Verdict.PASS;
            // Check code units first to bound the UTF-8 encoding allocation.
            if (mode != Mode.OFF && (label.startsWith(prefix) || label.length() > limit
                    || label.getBytes(StandardCharsets.UTF_8).length > limit)) {
                verdict = mode == Mode.OBSERVE ? Verdict.WOULD_BLOCK : Verdict.BLOCKED;
            }
            return new Decision(generation, verdict);
        }
    }

    private static final Pattern PREFIX = Pattern.compile("[A-Za-z]{1,16}");
    private final AtomicReference<Snapshot> active =
            new AtomicReference<>(new Snapshot(0, Mode.OFF, 0, "-"));

    public Snapshot pin() { return active.get(); }

    /** Atomic compare-and-set prevents a slower writer from restoring an older generation. */
    public void apply(int generation, Mode mode, int limit, String prefix) {
        if (generation <= 0 || mode == null || prefix == null
                || (mode == Mode.OFF
                    ? limit != 0 || !prefix.equals("-")
                    : limit < 1 || limit > 4096 || !PREFIX.matcher(prefix).matches())) {
            throw new IllegalArgumentException("Invalid guard snapshot");
        }
        Snapshot next = new Snapshot(generation, mode, limit, prefix);
        Snapshot before;
        do {
            before = active.get();
            if (generation <= before.generation()) {
                throw new IllegalArgumentException("Stale guard snapshot");
            }
        } while (!active.compareAndSet(before, next));
    }
}
