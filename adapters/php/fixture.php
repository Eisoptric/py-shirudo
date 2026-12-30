<?php
declare(strict_types=1);

use DependShirudo\Blocked;
use DependShirudo\Invocation;
use DependShirudo\Slot;

require_once __DIR__ . '/Slot.php';
require_once __DIR__ . '/MethodSlot.php';

function number(string $token): int
{
    if (preg_match('/\A(?:0|[1-9][0-9]{0,9})\z/', $token) !== 1 || $token > 2147483647) {
        throw new InvalidArgumentException();
    }
    return (int)$token;
}

function result(Invocation $pin): string
{
    $calls = 0;
    try {
        $pin->invoke(static function () use (&$calls) { ++$calls; });
    } catch (Blocked) {
        // A refusal leaves the counter unchanged.
    }
    return "RESULT {$pin->generation()} {$pin->decision()} $calls";
}

function command(Slot $slot, array &$pins, string $line, DependShirudo\MethodSlot $unit, Closure $total): string
{
    $parts = explode(' ', $line);
    foreach ($parts as $part) {
        if (preg_match('/(*UCP)\A\S+\z/u', $part) !== 1) {
            return 'ERROR';
        }
    }
    $count = count($parts);
    if ($parts[0] === 'MSET' && ($count === 4 || $count === 5)) {
        $unit->apply(number($parts[1]), $parts[2], number($parts[3]), $count === 5 ? number($parts[4]) : null);
        return "OK {$parts[1]}";
    }
    if ($parts === ['MGET']) return "VALUE " . $total();
    if ($parts === ['MSTATE']) {
        $m = $unit->pin();
        return "METHOD {$m->generation} {$m->mode} {$m->variant} {$m->active}";
    }
    if ($parts === ['MPIN'] && !isset($pins[':method'])) {
        $held = $pins[':method'] = $unit->pin();
        return "HELD {$held->generation}";
    }
    if ($parts === ['MEND'] && isset($pins[':method'])) {
        $held = $pins[':method'];
        unset($pins[':method']);
        return "VALUE " . ($held->implementation)(7);
    }
    if ($parts[0] === 'APPLY' && $count === 5) {
        $next = $slot->apply(number($parts[1]), $parts[2], number($parts[3]), $parts[4]);
        return "OK {$next->generation}";
    }
    if ($parts[0] === 'BEGIN' && $count === 3) {
        $id = $parts[1];
        if (preg_match('/\A[A-Za-z0-9]{1,32}\z/', $id) !== 1 || isset($pins[$id])) {
            return 'ERROR';
        }
        $pin = $pins[$id] = $slot->pin($parts[2]);
        return "PIN {$pin->generation()}";
    }
    if ($parts[0] === 'END' && $count === 2 && isset($pins[$parts[1]])) {
        $pin = $pins[$parts[1]];
        unset($pins[$parts[1]]);
        return result($pin);
    }
    if ($parts[0] === 'CALL' && $count === 2) {
        return result($slot->pin($parts[1]));
    }
    if ($parts === ['STATE']) {
        $state = $slot->state();
        return "STATE {$state->generation} {$state->mode}";
    }
    return $parts === ['QUIT'] ? 'BYE' : 'ERROR';
}

$slot = new Slot();
$unit = new DependShirudo\MethodSlot(fn($x) => $x, fn($x) => 2 * $x, fn($x) => 3 * $x);
$total = fn() => $unit(7);
$pins = [];
while (($line = fgets(STDIN)) !== false) {
    try {
        $response = command($slot, $pins, preg_replace('/\r?\n\z/', '', $line), $unit, $total);
    } catch (InvalidArgumentException) {
        $response = 'ERROR';
    }
    fwrite(STDOUT, $response . "\n");
    fflush(STDOUT);
    if ($response === 'BYE') {
        break;
    }
}
