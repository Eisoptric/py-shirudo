import dev.dependshirudo.runtime.GuardSlot;
import dev.dependshirudo.runtime.MethodSlot;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.util.function.IntUnaryOperator;
import dev.dependshirudo.runtime.GuardSlot.Mode;
import dev.dependshirudo.runtime.GuardSlot.Snapshot;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/** Local R1 test driver only. No deployment or production listener. */
public final class Conformance {
    private static final Pattern UINT = Pattern.compile("0|[1-9][0-9]{0,9}");
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9]{1,32}");
    private static final Pattern LABEL = Pattern.compile("\\S+", Pattern.UNICODE_CHARACTER_CLASS);
    private final GuardSlot slot = new GuardSlot();
    private final MethodSlot unit = new MethodSlot(body(x -> x), body(x -> 2*x), body(x -> 3*x));
    private final MethodHandle entry = unit.entry();
    private MethodSlot.Revision held;

    private static MethodHandle body(IntUnaryOperator fn) {
        try {
            return MethodHandles.publicLookup().findVirtual(IntUnaryOperator.class, "applyAsInt",
                    MethodType.methodType(int.class, int.class)).bindTo(fn);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    private static int total(MethodHandle handle) {
        try { return (int) handle.invokeExact(7); }
        catch (Throwable e) { throw new AssertionError(e); }
    }
    private final Map<String, Pending> pending = new HashMap<>();
    private record Pending(Snapshot snapshot, String label) {}

    private static int integer(String text) {
        if (!UINT.matcher(text).matches()) throw new IllegalArgumentException();
        return Integer.parseInt(text);
    }

    private static String finish(Snapshot snapshot, String label) {
        var decision = snapshot.evaluate(label);
        int[] calls = {0};
        try {
            decision.invoke(() -> ++calls[0]);
        } catch (GuardSlot.Refusal refused) {
            if (refused.generation() != snapshot.generation()) throw new AssertionError();
        }
        return "RESULT " + decision.generation() + " "
                + decision.verdict().name().toLowerCase(Locale.ROOT) + " " + calls[0];
    }

    private String execute(String line) {
        String[] p = line.split(" ", -1);
        switch (p[0]) {
            case "MSET" -> {
                if (p.length == 4) unit.apply(integer(p[1]), p[2], integer(p[3]));
                else if (p.length == 5) unit.apply(integer(p[1]), p[2], integer(p[3]), integer(p[4]));
                else return "ERROR";
                return "OK " + p[1];
            }
            case "MGET" -> { return p.length == 1 ? "VALUE " + total(entry) : "ERROR"; }
            case "MSTATE" -> {
                if (p.length != 1) return "ERROR";
                var m = unit.pin();
                return "METHOD " + m.generation() + " " + m.mode() + " " + m.variant() + " " + m.active();
            }
            case "MPIN" -> {
                if (p.length != 1 || held != null) return "ERROR";
                held = unit.pin();
                return "HELD " + held.generation();
            }
            case "MEND" -> {
                if (p.length != 1 || held == null) return "ERROR";
                var old = held;
                held = null;
                return "VALUE " + total(old.body());
            }
            case "APPLY" -> {
                if (p.length != 5) return "ERROR";
                Mode mode = switch (p[2]) {
                    case "observe" -> Mode.OBSERVE;
                    case "enforce" -> Mode.ENFORCE;
                    case "off" -> Mode.OFF;
                    default -> throw new IllegalArgumentException();
                };
                int generation = integer(p[1]);
                slot.apply(generation, mode, integer(p[3]), p[4]);
                return "OK " + generation;
            }
            case "BEGIN" -> {
                if (p.length != 3 || !ID.matcher(p[1]).matches()
                        || !LABEL.matcher(p[2]).matches() || pending.containsKey(p[1])) return "ERROR";
                Snapshot snapshot = slot.pin();
                pending.put(p[1], new Pending(snapshot, p[2]));
                return "PIN " + snapshot.generation();
            }
            case "END" -> {
                if (p.length != 2) return "ERROR";
                Pending call = pending.remove(p[1]);
                return call == null ? "ERROR" : finish(call.snapshot(), call.label());
            }
            case "CALL" -> {
                if (p.length != 2 || !LABEL.matcher(p[1]).matches()) return "ERROR";
                return finish(slot.pin(), p[1]);
            }
            case "STATE" -> {
                if (p.length != 1) return "ERROR";
                Snapshot now = slot.pin();
                return "STATE " + now.generation() + " " + now.mode().name().toLowerCase(Locale.ROOT);
            }
            case "QUIT" -> { return p.length == 1 ? "BYE" : "ERROR"; }
            default -> { return "ERROR"; }
        }
    }

    public static void main(String[] args) throws Exception {
        var driver = new Conformance();
        // Decode each line independently so malformed UTF-8 cannot invalidate the next command.
        var reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.ISO_8859_1));
        var out = new PrintWriter(System.out, true, StandardCharsets.UTF_8);
        var decoder = StandardCharsets.UTF_8.newDecoder();
        for (String line; (line = reader.readLine()) != null; ) {
            String response;
            try {
                var bytes = ByteBuffer.wrap(line.getBytes(StandardCharsets.ISO_8859_1));
                response = driver.execute(decoder.decode(bytes).toString());
            } catch (IllegalArgumentException | CharacterCodingException e) {
                response = "ERROR";
            }
            out.println(response);
            if (response.equals("BYE")) break;
        }
    }
}
