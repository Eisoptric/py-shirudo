<?php
declare(strict_types=1);

namespace DependShirudo;

final readonly class MethodRevision
{
    public function __construct(public int $generation, public string $mode,
        public int $variant, public int $active, public \Closure $implementation) {}
}

// Per long-running PHP worker. No function resolution from a supplied string.
final class MethodSlot
{
    private readonly array $table;
    private MethodRevision $current;

    public function __construct(\Closure $original, \Closure ...$variants)
    {
        if (count($variants) > 65535) throw new \InvalidArgumentException();
        $this->table = [$original, ...array_values($variants)];
        $this->current = new MethodRevision(0, 'off', 0, 0, $original);
    }

    public function pin(): MethodRevision { return $this->current; }

    public function __invoke(mixed ...$args): mixed
    {
        return ($this->current->implementation)(...$args);
    }

    public function apply(int $generation, string $mode, int $variant, ?int $previous = null): MethodRevision
    {
        if ($generation <= $this->current->generation || $generation > 2147483647 ||
            !isset($this->table[$variant]) || ($previous !== null && !isset($this->table[$previous])) ||
            !in_array($mode, ['off', 'observe', 'enforce'], true) ||
            ($mode === 'off') !== ($variant === 0)) throw new \InvalidArgumentException();
        $active = $mode === 'observe' ? ($previous ?? $this->current->active) : $variant;
        return $this->current = new MethodRevision($generation, $mode, $variant, $active, $this->table[$active]);
    }
}
