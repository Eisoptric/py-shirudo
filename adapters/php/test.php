<?php
declare(strict_types=1);

use DependShirudo\Blocked;
use DependShirudo\Slot;

require_once __DIR__ . '/Slot.php';

function check(bool $ok): void
{
    if (!$ok) {
        throw new RuntimeException('Slot test failed');
    }
}

$slot = new Slot();
check($slot->state()->generation === 0 && $slot->state()->mode === 'off');
check($slot->pin('abc')->invoke(static fn() => null) === null);
$slot->apply(1, 'observe', 3, 'A');
check($slot->pin('a')->decision() === 'pass' && $slot->pin('A')->decision() === 'would_block');
check($slot->pin('星')->decision() === 'pass' && $slot->pin('星a')->decision() === 'would_block');

$label = 'Abc';
$pending = $slot->pin($label);
$label = 'B';
check($pending->decision() === 'would_block');
$calls = 0;
$originalResult = new stdClass();
$observed = $pending->invoke(static function () use ($slot, &$calls, $originalResult) {
    ++$calls;
    $slot->apply(2, 'enforce', 3, 'A');
    return $originalResult;
});
check($calls === 1 && $observed === $originalResult);
check($pending->generation() === 1 && $pending->decision() === 'would_block');

try {
    $slot->pin('A')->invoke(static function () use (&$calls) { ++$calls; });
    throw new RuntimeException('Expected refusal');
} catch (Blocked) {
    check($calls === 1);
}

$failure = new RuntimeException();
try {
    $slot->pin('B')->invoke(static fn() => throw $failure);
    throw new RuntimeException('Original failure lost');
} catch (RuntimeException $error) {
    check($error === $failure);
}

$stale = $slot->state();
foreach ([[1, 'off', 0, '-'], [2, 'observe', 1, 'a'], [3, 'observe', 0, 'a'],
          [3, 'observe', 4097, 'a'], [3, 's', 1, 'a'], [3, 'off', 0, 'x'],
          [3, 'enforce', 1, str_repeat('a', 17)], [3, 'enforce', 1, 'é'],
          [3, 'enforce', 1, 'a1'], [3.0, 'off', 0, '-'], [2147483648, 'off', 0, '-']] as $args) {
    try {
        $slot->apply(...$args);
        throw new RuntimeException('Accepted invalid snapshot');
    } catch (InvalidArgumentException) {
        check($slot->state() === $stale);
    }
}

// Simulate a request suspended while a ReactPHP event-loop callback updates the slot.
$request = new Fiber(static function () use ($slot): string {
    $pin = $slot->pin('A');
    Fiber::suspend($pin->generation());
    return $pin->decision();
});
check($request->start() === 2);
$slot->apply(3, 'off', 0, '-');
$request->resume();
check($request->getReturn() === 'blocked' && $slot->pin('A')->decision() === 'pass');
$slot->apply(2147483647, 'enforce', 4096, str_repeat('x', 16));
check($slot->pin(str_repeat('y', 4096))->decision() === 'pass');
echo 'PHP ', PHP_VERSION, ": callback, immutable pin, fiber and validation checks passed\n";
