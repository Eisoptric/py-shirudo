namespace DependShirudo;

public sealed record MethodRevision<T>(int Generation, GuardMode Mode, int Variant, int Active, T Body)
    where T : Delegate;

/// <summary>Immutable local implementations, selected by the trusted host.</summary>
public sealed class MethodSlot<T> where T : Delegate
{
    private readonly T[] _table;
    private MethodRevision<T> _current;

    public MethodSlot(T original, params T[] variants)
    {
        if (variants.Length > 65535) throw new ArgumentException("Too many variants");
        _table = [original, ..variants];
        if (_table.Any(f => f is null || f.GetType() != typeof(T) || f.GetInvocationList().Length != 1))
            throw new ArgumentException("Expected single delegates of the declared type");
        _current = new(0, GuardMode.Off, 0, 0, original);
    }

    public MethodRevision<T> Pin() => Volatile.Read(ref _current);

    public bool TryApply(int generation, GuardMode mode, int variant, int? previous = null)
    {
        if (variant < 0 || variant >= _table.Length || !Enum.IsDefined(mode) ||
            previous < 0 || previous >= _table.Length ||
            (mode == GuardMode.Off) != (variant == 0)) return false;
        var before = Pin();
        while (generation > before.Generation)
        {
            var active = mode == GuardMode.Observe ? previous ?? before.Active : variant;
            var next = new MethodRevision<T>(generation, mode, variant, active, _table[active]);
            var prior = Interlocked.CompareExchange(ref _current, next, before);
            if (ReferenceEquals(prior, before)) return true;
            before = prior;
        }
        return false;
    }
}
