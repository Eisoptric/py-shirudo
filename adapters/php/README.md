# PHP guard slot

PHP 8.2 or later. Keep the slot in the long-lived ReactPHP process, outside
the quote request callback. Each loop owns its slot. A snapshot change is
a single reference assignment with no await or user callback in the update.
This design assumes a single event-loop thread per process. It does not
coordinate independent PHP-FPM workers or shared mutable state across OS
threads.

```php
require_once __DIR__ . '/Slot.php';
$slot = new DependShirudo\Slot();
$quote = static function (string $label, callable $original) use ($slot) {
    $pin = $slot->pin($label);
    return $pin->invoke($original);
};

// Only the trusted adapter supplies a validated snapshot.
$slot->apply(1, 'observe', 32, 'Preview');
$quote('PreviewItem', static fn() => 42); // 42
$slot->apply(2, 'enforce', 32, 'Preview');
// The same callback now raises DependShirudo\Blocked for PreviewItem.
$slot->apply(3, 'off', 0, '-');
```

A pin exposes `generation()` and `decision()`. For deferred work retain the
pin in the request's continuation. Promise objects, other return values and
exceptions pass through unchanged. This library does not authenticate
updates, expose a network endpoint, or install itself in a service. Use it
after the trusted verification boundary.

Run `php -n test.php` in this directory. With no host PHP, use the existing
Demo quote image for an isolated test.

```sh
docker run --rm --pull never --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user 65534:65534 \
  --mount "type=bind,src=$PWD,dst=/adapter,readonly" --entrypoint php \
  ghcr.io/open-telemetry/demo:2.2.0-quote -n /adapter/test.php
```

The separate `./run.sh` fixture accepts [R1](../CONTRACT.md) on standard
input for local tests only. It selects host PHP 8.2+ or the same offline
image. No external extensions or Composer dependencies are required.
