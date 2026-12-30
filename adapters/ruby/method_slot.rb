# frozen_string_literal: true

module DependShirudo
  class MethodSlot
    Revision = Struct.new(:generation, :mode, :variant, :active, :implementation)

    def initialize(original, *variants)
      @table = [original, *variants].freeze
      raise ArgumentError unless variants.length <= 65_535 && @table.all? { |f| f.respond_to?(:call) }

      @lock = Mutex.new
      @current = Revision.new(0, 'off', 0, 0, original).freeze
    end

    def pin
      @lock.synchronize { @current }
    end

    def call(...)
      pin.implementation.call(...)
    end

    def apply(generation, mode, variant, previous = nil)
      raise ArgumentError unless generation.is_a?(Integer) && generation.between?(1, 2_147_483_647)
      raise ArgumentError unless variant.is_a?(Integer) && variant.between?(0, @table.length - 1)
      raise ArgumentError unless previous.nil? || (previous.is_a?(Integer) && previous.between?(0, @table.length - 1))
      raise ArgumentError unless %w[off observe enforce].include?(mode) && (mode == 'off') == variant.zero?

      @lock.synchronize do
        raise ArgumentError unless generation > @current.generation

        active = mode == 'observe' ? (previous || @current.active) : variant
        @current = Revision.new(generation, mode.dup.freeze, variant, active, @table.fetch(active)).freeze
      end
    end
  end
end
