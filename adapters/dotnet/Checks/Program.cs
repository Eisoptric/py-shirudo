using DependShirudo;

static void Check(bool passed)
{
    if (!passed) throw new InvalidOperationException("Conformance check failed.");
}

var slot = new GuardSlot();
var initial = slot.Capture();
Check(initial.Generation == 0 && initial.Mode == GuardMode.Off);
Check(initial.Evaluate("sample").Invoke(() => 23) == 23);
Check(slot.TryApply(1, GuardMode.Observe, 6, "No"));
var a = slot.Capture();
Check(a.Evaluate("天地").Outcome == Decision.Pass);
Check(a.Evaluate("天地a").Outcome == Decision.WouldBlock);
Check(a.Evaluate("🦊水").Outcome == Decision.WouldBlock);
Check(a.Evaluate("no").Outcome == Decision.Pass);
var observed = a.Evaluate("No");
Check(observed.Outcome == Decision.WouldBlock);
int calls = 0;
object value = new();
object returned = observed.Invoke(() => { calls++; return value; });
Check(ReferenceEquals(value, returned) && calls == 1);

var originalError = new InvalidOperationException("original");
try
{
    observed.Invoke<object>(() => { calls++; throw originalError; });
    throw new Exception("Lost original exception");
}
catch (InvalidOperationException ex) when (ReferenceEquals(ex, originalError)) { }
Check(calls == 2);

// Pin A in a real asynchronous operation, then swap to B while it is suspended.
var release = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
var pinned = slot.Capture();
Task<int> task = observed.Invoke(() => { calls++; return release.Task; });
Check(ReferenceEquals(task, release.Task));
Check(slot.TryApply(2, GuardMode.Enforce, 4096, "No"));
Check(slot.Capture().Generation == 2 && !task.IsCompleted);
Check(pinned.Evaluate("No").Outcome == Decision.WouldBlock);
release.SetResult(17);
Check(await task == 17 && calls == 3);

var b = slot.Capture();
try
{
    b.Evaluate("No").Invoke(() => ++calls);
    throw new Exception("Expected refusal");
}
catch (GuardRefusedException ex) when (ex.Generation == 2) { }
Check(calls == 3);
var failed = Task.FromException<int>(originalError);
try
{
    await b.Evaluate("yes").Invoke(() => failed);
    throw new Exception("Lost Task exception");
}
catch (InvalidOperationException ex) when (ReferenceEquals(ex, originalError)) { }

Check(!slot.TryApply(-1, GuardMode.Enforce, 1, "x"));
Check(!slot.TryApply(2, GuardMode.Off, 0, "-"));
Check(!slot.TryApply(3, GuardMode.Observe, 0, "x"));
Check(!slot.TryApply(3, GuardMode.Enforce, 4097, "x"));
Check(!slot.TryApply(3, GuardMode.Off, 1, "-"));
Check(!slot.TryApply(3, (GuardMode)42, 1, "x"));
foreach (var prefix in new string?[] { null, "", "-", "h1", "é", new string('a', 17) })
    Check(!slot.TryApply(3, GuardMode.Enforce, 1, prefix));
Check(ReferenceEquals(b, slot.Capture()));
Check(slot.TryApply(3, GuardMode.Off, 0, "-"));
Check(slot.Capture().Evaluate("No").Outcome == Decision.Pass);
Check(b.Evaluate("No").Outcome == Decision.Blocked);

// Two publishers can race. A stale update must never undo a newer update.
Parallel.For(4, 4097, generation =>
{
    var before = slot.Capture();
    bool even = generation % 2 == 0;
    slot.TryApply(generation, even ? GuardMode.Observe : GuardMode.Enforce, 1, "X");
    var after = slot.Capture();
    Check(after.Generation >= generation && after.Generation >= before.Generation);
    Check(after.Evaluate("X").Outcome == (after.Generation % 2 == 0
        ? Decision.WouldBlock : Decision.Blocked));
});
Check(slot.Capture().Generation == 4096);
Check(slot.TryApply(int.MaxValue, GuardMode.Enforce, 1, new string('x', 16)));
Check(!slot.TryApply(4097, GuardMode.Observe, 1, "Y"));
Console.WriteLine("OK: .NET snapshot, UTF-8, callback, async, withdrawal and concurrent publishers.");
