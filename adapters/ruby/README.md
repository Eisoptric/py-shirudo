# Ruby guard slot

Use one `DependShirudo::Slot` per registered entry point in each Ruby process.
The application pins the slot at entry and keeps that invocation until completion.
The slot lock covers only snapshot selection and publication. The immutable pin
retains the old behavior across updates, including a withdrawal.

For example, an email renderer in a test application can delegate through a
stable entry point. The original receives its original arguments and block.

```ruby
require_relative 'slot'
slot = DependShirudo::Slot.new
render = ->(label, &original) { slot.pin(label).invoke(&original) }

# Only the trusted adapter supplies a validated snapshot.
slot.apply(1, 'observe', 32, 'Preview')
render.call('PreviewItem') { 'rendered' }  # => 'rendered'
slot.apply(2, 'enforce', 32, 'Preview')
# The same render object now raises DependShirudo::Blocked for PreviewItem.
slot.apply(3, 'off', 0, '-')
```

A pin exposes `generation` and `decision` for reporting. Original results and
exceptions pass through unchanged. In a multi-process server each worker
must receive the validated update and report independently. This library
does not authenticate updates, expose a network endpoint, or register a
hook in a live service. Use after the trusted verification boundary.

Run `ruby --disable-gems test.rb` in this directory. The separate `./run.sh`
fixture accepts [R1](../CONTRACT.md) on standard input for local tests only.
The library and fixture need no third-party gems.
