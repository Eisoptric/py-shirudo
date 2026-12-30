<?php
declare(strict_types=1);

namespace DependShirudo;

use InvalidArgumentException;
use RuntimeException;

final class Blocked extends RuntimeException {}

final readonly class Snapshot
{
    public function __construct(
        public int $generation,
        public string $mode,
        public int $limit,
        public string $prefix
    ) {}
}

/** One slot on one PHP event-loop thread. No user code can yield during publication. */
final class Slot
{
    private Snapshot $current;

    public function __construct()
    {
        $this->current = new Snapshot(0, 'off', 0, '-');
    }

    public function state(): Snapshot
    {
        return $this->current;
    }

    /** The trusted caller is responsible for verifying the signed artifact first. */
    public function apply(mixed $generation, mixed $mode, mixed $limit, mixed $prefix): Snapshot
    {
        // Reject coercions even if the caller has strict_types disabled.
        if (!is_int($generation) || $generation < 1 || $generation > 2147483647 ||
            !is_int($limit) || !is_string($prefix) || !is_string($mode)) {
            throw new InvalidArgumentException('Invalid snapshot fields');
        }

        $valid = match ($mode) {
            'off' => $limit === 0 && $prefix === '-',
            'observe', 'enforce' => $limit >= 1 && $limit <= 4096 &&
                preg_match('/\A[A-Za-z]{1,16}\z/', $prefix) === 1,
            default => false,
        };
        if (!$valid || $generation <= $this->current->generation) {
            throw new InvalidArgumentException('Invalid or stale snapshot');
        }

        return $this->current = new Snapshot($generation, $mode, $limit, $prefix);
    }

    public function pin(string $label): Invocation
    {
        return new Invocation($this->current, $label);
    }
}

final readonly class Invocation
{
    public function __construct(private Snapshot $snapshot, private string $label)
    {
        if (preg_match('//u', $label) !== 1) {
            throw new InvalidArgumentException('Expected UTF-8');
        }
    }

    public function generation(): int
    {
        return $this->snapshot->generation;
    }

    public function decision(): string
    {
        $policy = $this->snapshot;
        if ($policy->mode === 'off' ||
            (strlen($this->label) <= $policy->limit && !str_starts_with($this->label, $policy->prefix))) {
            return 'pass';
        }
        return $policy->mode === 'observe' ? 'would_block' : 'blocked';
    }

    public function invoke(callable $original): mixed
    {
        if ($this->decision() === 'blocked') {
            throw new Blocked('Guard refused call');
        }
        return $original();
    }

    public function __debugInfo(): array
    {
        return ['generation' => $this->generation()];
    }
}
