using System.Globalization;
using System.Text;
using DependShirudo;

CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
Console.InputEncoding = new UTF8Encoding(false);
Console.OutputEncoding = new UTF8Encoding(false);
var slot = new GuardSlot();
var unit = new MethodSlot<Func<int, int>>(x => x, x => 2 * x, x => 3 * x);
Func<int> total = () => unit.Pin().Body(7);
MethodRevision<Func<int, int>>? held = null;
var pending = new Dictionary<string, (GuardSnapshot Pin, string Label)>(StringComparer.Ordinal);

while (Console.ReadLine() is string line)
{
    string result = Process(line.Split(' '));
    Console.WriteLine(result);
    Console.Out.Flush();
    if (result == "BYE") break;
}

string Process(string[] parts)
{
    switch (parts)
    {
        case ["MSET", var revision, var methodMode, var variant, ..]
            when parts.Length <= 5 && Number(revision, out int gen) && Number(variant, out int index):
            int? previous = null;
            if (parts.Length == 5) {
                if (!Number(parts[4], out int prev)) return "ERROR";
                previous = prev;
            }
            var action = methodMode switch
            {
                "observe" => GuardMode.Observe, "enforce" => GuardMode.Enforce,
                "off" => GuardMode.Off, _ => (GuardMode)(-1)
            };
            return unit.TryApply(gen, action, index, previous) ? $"OK {gen}" : "ERROR";
        case ["MGET"]:
            return $"VALUE {total()}";
        case ["MSTATE"]:
            var m = unit.Pin();
            return $"METHOD {m.Generation} {m.Mode.ToString().ToLowerInvariant()} {m.Variant} {m.Active}";
        case ["MPIN"] when held is null:
            held = unit.Pin();
            return $"HELD {held.Generation}";
        case ["MEND"] when held is not null:
            var old = held;
            held = null;
            return $"VALUE {old.Body(7)}";
        case ["APPLY", var version, var mode, var bytes, var prefix]
             when Number(version, out int generation) && Number(bytes, out int limit):
            var policy = mode switch
            {
                "observe" => GuardMode.Observe,
                "enforce" => GuardMode.Enforce,
                "off" => GuardMode.Off,
                _ => (GuardMode)(-1)
            };
            return slot.TryApply(generation, policy, limit, prefix) ? $"OK {generation}" : "ERROR";
        case ["BEGIN", var id, var label] when ValidId(id) && ValidLabel(label):
            var pin = slot.Capture();
            return pending.TryAdd(id, (pin, label)) ? $"PIN {pin.Generation}" : "ERROR";
        case ["END", var id] when pending.Remove(id, out var call):
            return Run(call.Pin, call.Label);
        case ["CALL", var label] when ValidLabel(label):
            return Run(slot.Capture(), label);
        case ["STATE"]:
            var state = slot.Capture();
            return $"STATE {state.Generation} {state.Mode.ToString().ToLowerInvariant()}";
        case ["QUIT"]:
            return "BYE";
        default:
            return "ERROR";
    }
}

static bool Number(string text, out int value)
{
    value = 0;
    return text.Length is >= 1 and <= 10 && (text.Length == 1 || text[0] != '0') &&
           text.All(char.IsAsciiDigit) && int.TryParse(text, NumberStyles.None,
                                                       CultureInfo.InvariantCulture, out value);
}

static bool ValidId(string id) => id.Length is >= 1 and <= 32 && id.All(char.IsAsciiLetterOrDigit);
static bool ValidLabel(string label) => label.Length > 0 && !label.Any(char.IsWhiteSpace);

static string Run(GuardSnapshot snapshot, string label)
{
    int calls = 0;
    var decision = snapshot.Evaluate(label);
    try
    {
        decision.Invoke(() => ++calls);
    }
    catch (GuardRefusedException) when (decision.Outcome == Decision.Blocked) { }
    var outcome = decision.Outcome switch
    {
        Decision.Pass => "pass",
        Decision.WouldBlock => "would_block",
        Decision.Blocked => "blocked",
        _ => throw new InvalidOperationException()
    };
    return $"RESULT {decision.Generation} {outcome} {calls}";
}
