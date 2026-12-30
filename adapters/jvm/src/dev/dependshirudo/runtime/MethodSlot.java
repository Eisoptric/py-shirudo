package dev.dependshirudo.runtime;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.VolatileCallSite;
import java.util.Set;

/** A typed JVM call site owned by the embedding application. Java 17 / Kotlin. */
public final class MethodSlot {
    public record Revision(int generation, String mode, int variant, int active, MethodHandle body) {}
    private final MethodHandle[] table;
    private final VolatileCallSite site;
    private Revision current;

    public MethodSlot(MethodHandle original, MethodHandle... variants) {
        if (variants.length > 65535) throw new IllegalArgumentException();
        table = new MethodHandle[variants.length + 1];
        table[0] = original.asFixedArity();
        for (int i = 0; i < variants.length; i++) {
            if (!original.type().equals(variants[i].type()))
                throw new IllegalArgumentException("different method type");
            table[i + 1] = variants[i].asFixedArity();
        }
        site = new VolatileCallSite(table[0]);
        current = new Revision(0, "off", 0, 0, table[0]);
    }

    /** Bind this once. Existing invokers see the new target without a restart. */
    public MethodHandle entry() { return site.dynamicInvoker(); }
    public synchronized Revision pin() { return current; }

    public synchronized void apply(int generation, String mode, int variant) {
        apply(generation, mode, variant, current.active());
    }

    public synchronized void apply(int generation, String mode, int variant, int previous) {
        if (generation <= current.generation() || variant < 0 || variant >= table.length ||
            previous < 0 || previous >= table.length ||
            mode == null || !Set.of("off", "observe", "enforce").contains(mode) ||
            mode.equals("off") != (variant == 0)) throw new IllegalArgumentException();
        int active = mode.equals("observe") ? previous : variant;
        var next = new Revision(generation, mode, variant, active, table[active]);
        site.setTarget(next.body());
        current = next;
    }
}
