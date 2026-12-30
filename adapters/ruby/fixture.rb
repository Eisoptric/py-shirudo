# frozen_string_literal: true

require_relative 'slot'
require_relative 'method_slot'

class Fixture
  def initialize
    @slot = DependShirudo::Slot.new
    @pins = {}
    @unit = DependShirudo::MethodSlot.new(->(x) { x }, ->(x) { 2 * x }, ->(x) { 3 * x })
    @total = method(:total)
  end

  def total
    @unit.call(7)
  end

  def number(token)
    raise ArgumentError unless token.match?(/\A(?:0|[1-9][0-9]{0,9})\z/)

    Integer(token, 10)
  end

  def result(pin)
    calls = 0
    begin
      pin.invoke { calls += 1 }
    rescue DependShirudo::Blocked
      # Refusal is part of the fixture's output.
    end
    "RESULT #{pin.generation} #{pin.decision} #{calls}"
  end

  def command(line)
    raise ArgumentError unless line.valid_encoding?

    fields = line.split(/ /, -1)
    raise ArgumentError if fields.any? { |v| v.empty? || v.match?(/[[:space:]]/) }

    op, arg, label, limit, prefix = fields
    case [op, fields.length]
    when ['MSET', 4], ['MSET', 5]
      @unit.apply(number(arg), label, number(limit), prefix && number(prefix))
      "OK #{arg}"
    when ['MGET', 1]
      "VALUE #{@total.call}"
    when ['MSTATE', 1]
      m = @unit.pin
      "METHOD #{m.generation} #{m.mode} #{m.variant} #{m.active}"
    when ['MPIN', 1]
      raise ArgumentError if @held
      @held = @unit.pin
      "HELD #{@held.generation}"
    when ['MEND', 1]
      raise ArgumentError unless @held
      old, @held = @held, nil
      "VALUE #{old.implementation.call(7)}"
    when ['APPLY', 5]
      state = @slot.apply(number(arg), label, number(limit), prefix)
      "OK #{state.generation}"
    when ['BEGIN', 3]
      raise ArgumentError unless arg.match?(/\A[A-Za-z0-9]{1,32}\z/) && !@pins.key?(arg)

      pin = @pins[arg] = @slot.pin(label)
      "PIN #{pin.generation}"
    when ['END', 2]
      result(@pins.delete(arg) { raise ArgumentError })
    when ['CALL', 2]
      result(@slot.pin(arg))
    when ['STATE', 1]
      state = @slot.state
      "STATE #{state.generation} #{state.mode}"
    when ['QUIT', 1]
      'BYE'
    else
      'ERROR'
    end
  rescue ArgumentError
    'ERROR'
  end
end

STDIN.binmode
STDOUT.sync = true
fixture = Fixture.new
STDIN.each_line do |line|
  line = line.sub(/\r?\n\z/, '').force_encoding(Encoding::UTF_8)
  response = fixture.command(line)
  puts response
  break if response == 'BYE'
end
