# .NET 10 guard slot

`Runtime/DependShirudo.csproj` is a dependency-free library for a registered C# method entry. Use one long-lived `GuardSlot` per target. Validate all authorizations, artifacts, target bindings and generation state outside the slot. Only the trusted adapter may call `TryApply`. An R1 command stream is only a local engineering fixture, never a deployment interface.

```csharp
using DependShirudo;

var slot = new GuardSlot(); // normally provided as a service singleton
slot.TryApply(1, GuardMode.Observe, 24, "Sample");

Task<T> Run<T>(string label, Func<Task<T>> original)
{
    var decision = slot.Capture().Evaluate(label);
    // Record only decision.Generation, Mode and Outcome.
    return decision.Invoke(original);
}
```

Capture at call entry and keep that snapshot when work crosses an await. A stale or invalid update returns false. The original delegate runs exactly once on pass or observed match and returns its own value, including a Task. A blocked call throws `GuardRefusedException` synchronously without invoking the delegate. For withdrawal, publish a higher generation with `GuardMode.Off`, byte limit 0 and prefix `"-"`. The slot is process-local. The deployment boundary must handle persistent generation tracking across restarts.

For the OpenTelemetry cart service, wire this library to an explicit method entry during the initial application build. For accounting, pin one snapshot per consumed message. Neither setup requires a second profiler. The tests here exercise the library in isolation and do not establish coverage of the Demo containers.

## Run

From the repository root, use `./adapters/dotnet/run.sh --test` for the typed and concurrent tests. Use `./adapters/dotnet/run.sh` for the interactive [R1 fixture](../CONTRACT.md). Both commands select a local .NET 10 SDK when available. Otherwise they require Docker and the already cached `mcr.microsoft.com/dotnet/sdk:10.0` image. The container is isolated from the network and receives only this directory, mounted read-only. No external NuGet packages are required.

Example input for a single process:

```text
APPLY 1 observe 4 Blue
BEGIN label1 Blue
APPLY 2 enforce 4 Blue
CALL Blue
END label1
APPLY 3 off 0 -
CALL Blue
QUIT
```

The calls report `RESULT 2 blocked 0`, `RESULT 1 would_block 1` and `RESULT 3 pass 1` in that order.
