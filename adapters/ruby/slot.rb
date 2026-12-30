# frozen_string_literal: true

# A local, in-process slot. A trusted caller supplies previously verified policy data.
module DependShirudo
  class Blocked < StandardError; end

  class Slot
    Snapshot = Struct.new(:generation, :mode, :limit, :prefix)
    private_constant :Snapshot

    def initialize
      @mutex = Mutex.new
      @current = Snapshot.new(0, 'off', 0, '-').freeze
    end

    def state
      @mutex.synchronize { @current }
    end

    def apply(generation, mode, limit, prefix)
      raise ArgumentError unless Integer === generation && generation.between?(1, 2_147_483_647)
      raise ArgumentError unless Integer === limit && String === mode && String === prefix

      # Copy mutable caller strings before validation and publication.
      mode = String.new(mode).freeze
      prefix = String.new(prefix).freeze
      case mode
      when 'off'
        raise ArgumentError unless limit.zero? && prefix == '-'
      when 'observe', 'enforce'
        raise ArgumentError unless limit.between?(1, 4096) && prefix.ascii_only? &&
                                   prefix.match?(/\A[A-Za-z]{1,16}\z/)
      else
        raise ArgumentError
      end
      replacement = Snapshot.new(generation, mode, limit, prefix).freeze
      @mutex.synchronize do
        raise ArgumentError if generation <= @current.generation

        @current = replacement
      end
    end

    # Capture policy and label at entry. The callback runs outside the slot lock.
    def pin(label)
      Invocation.new(state, label)
    end
  end

  class Invocation
    def initialize(snapshot, label)
      raise ArgumentError unless String === label

      @snapshot = snapshot
      @label = String.new(label).force_encoding(Encoding::UTF_8).freeze
      raise ArgumentError unless @label.valid_encoding?

      freeze
    end

    def generation
      @snapshot.generation
    end

    def decision
      return 'pass' if @snapshot.mode == 'off'
      return 'pass' unless @label.bytesize > @snapshot.limit || @label.start_with?(@snapshot.prefix)

      @snapshot.mode == 'observe' ? 'would_block' : 'blocked'
    end

    def invoke
      raise Blocked, 'guard refused call' if decision == 'blocked'

      yield
    end

    def inspect
      "#<DependShirudo::Invocation generation=#{generation}>"
    end
  end
end
