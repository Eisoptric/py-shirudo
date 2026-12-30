using System.Text;

namespace DependShirudo;

public enum GuardMode { Off, Observe, Enforce }
public enum Decision { Pass, WouldBlock, Blocked }

/// <summary>One explicitly registered call site, updated by a trusted local caller.</summary>
public sealed class GuardSlot
{
    private GuardSnapshot _current = new(0, GuardMode.Off, 0, "-");

    /// <summary>Keep this object for the entire lifetime of one call.</summary>
    public GuardSnapshot Capture() => Volatile.Read(ref _current);

    /// <summary>Publish an already authenticated snapshot. Ignore invalid or stale input.</summary>
    public bool TryApply(int generation, GuardMode mode, int maxBytes, string? prefix)
    {
        if (generation <= 0 || prefix is null) return false;
        switch (mode)
        {
            case GuardMode.Off:
                if (maxBytes != 0 || prefix != "-") return false;
                break;
            case GuardMode.Observe:
            case GuardMode.Enforce:
                if (maxBytes is < 1 or > 4096 || prefix.Length is < 1 or > 16 ||
                    !prefix.All(char.IsAsciiLetter)) return false;
                break;
            default:
                return false;
        }

        var next = new GuardSnapshot(generation, mode, maxBytes, prefix);
        var current = Capture();
        while (current.Generation < generation)
        {
            // Another publisher may have advanced the generation after our read.
            var previous = Interlocked.CompareExchange(ref _current, next, current);
            if (ReferenceEquals(previous, current)) return true;
            current = previous;
        }
        return false;
    }
}

public sealed class GuardSnapshot
{
    private readonly int _maxBytes;
    private readonly string _prefix;
    public int Generation { get; }
    public GuardMode Mode { get; }

    internal GuardSnapshot(int generation, GuardMode mode, int maxBytes, string prefix)
    {
        Generation = generation;
        Mode = mode;
        _maxBytes = maxBytes;
        _prefix = prefix;
    }

    /// <summary>Decide once, without retaining the caller's label.</summary>
    public CallDecision Evaluate(string label)
    {
        ArgumentNullException.ThrowIfNull(label);
        bool match = Mode != GuardMode.Off &&
                     (label.StartsWith(_prefix, StringComparison.Ordinal) ||
                      Encoding.UTF8.GetByteCount(label) > _maxBytes);
        var decision = !match ? Decision.Pass :
                       Mode == GuardMode.Observe ? Decision.WouldBlock : Decision.Blocked;
        return new CallDecision(Generation, Mode, decision);
    }
}

public readonly record struct CallDecision(int Generation, GuardMode Mode, Decision Outcome)
{
    /// <summary>Return the original result directly, including Task and ValueTask instances.</summary>
    public T Invoke<T>(Func<T> original)
    {
        if (Outcome == Decision.Blocked) throw new GuardRefusedException(Generation);
        return original();
    }
}

public sealed class GuardRefusedException(int generation) : Exception("Guard refused the call.")
{
    public int Generation { get; } = generation;
}
