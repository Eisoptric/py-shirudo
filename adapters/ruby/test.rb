# frozen_string_literal: true

require_relative 'slot'

def check(value)
  raise 'slot test failed' unless value
end

slot = DependShirudo::Slot.new
check(slot.state.mode == 'off' && slot.state.generation.zero?)
check(slot.pin('abc').invoke { false } == false)
prefix = +'A'
mode = +'observe'
slot.apply(1, mode, 3, prefix)
prefix.replace('B')
mode.replace('enforce')
check(slot.state.frozen? && slot.state.prefix.frozen? && slot.state.mode.frozen?)
check(slot.pin('a').decision == 'pass' && slot.pin('A').decision == 'would_block')
check(slot.pin('星').decision == 'pass' && slot.pin('星1').decision == 'would_block')

label = +'Abc'
pending = slot.pin(label)
label.replace('B')
check(pending.decision == 'would_block')
check(!pending.inspect.include?('Abc'))
calls = 0
original_result = Object.new
observed = pending.invoke do
  calls += 1
  slot.apply(2, 'enforce', 3, 'A')
  original_result
end
check(calls == 1 && observed.equal?(original_result))
check(pending.generation == 1 && pending.decision == 'would_block')

begin
  slot.pin('A').invoke { calls += 1 }
  raise 'expected refusal'
rescue DependShirudo::Blocked
  check(calls == 1)
end
failure = StandardError.new
begin
  slot.pin('B').invoke { raise failure }
rescue StandardError => error
  check(error.equal?(failure))
else
  raise 'original failure lost'
end

stale = slot.state
[[1, 'off', 0, '-'], [2, 'observe', 1, 'a'], [3, 'observe', 0, 'a'],
 [3, 'observe', 4097, 'a'], [3, 's', 1, 'a'], [3, 'off', 0, 'x'],
 [3, 'enforce', 3, 'a' * 17], [3, 'enforce', 1, 'é'], [3, 'enforce', 1, 'a1'],
 [3.0, 'off', 0, '-'], [2_147_483_648, 'off', 0, '-']].each do |args|
  begin
    slot.apply(*args)
    raise 'accepted invalid snapshot'
  rescue ArgumentError
    check(slot.state.equal?(stale))
  end
end

# A worker entering before a swap finishes on its pinned generation.
ready = Queue.new
release = Queue.new
worker = Thread.new do
  pin = slot.pin('A')
  ready.push(pin.generation)
  release.pop
  pin.decision
end
check(ready.pop == 2)
slot.apply(3, 'off', 0, '-')
release.push(true)
check(worker.value == 'blocked' && slot.pin('A').decision == 'pass')

# A racing writer can never roll back a newer generation.
writers = (4..24).map do |generation|
  Thread.new do
    slot.apply(generation, 'observe', generation, 'X')
  rescue ArgumentError
    raise unless slot.state.generation > generation
  end
end
writers.each(&:value)
check(slot.state.generation == 24 && slot.state.limit == 24)
slot.apply(2_147_483_647, 'enforce', 4096, 'x' * 16)
check(slot.pin('y' * 4096).decision == 'pass')
puts "Ruby #{RUBY_VERSION}: callback, immutable pin, concurrency and validation checks passed"
