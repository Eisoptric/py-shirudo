'use strict';

// One stable function per application method. Keep this, arguments, promises
// and synchronous exceptions intact. Capturing entry never pins a revision.
class MethodSlot {
  #table;
  #current;

  constructor(original, ...variants) {
    this.#table = [original, ...variants];
    if (variants.length > 65535 || this.#table.some(f => typeof f !== 'function')) {
      throw new TypeError('invalid method table');
    }
    this.#current = Object.freeze({generation: 0, mode: 'off', variant: 0, active: 0, implementation: original});
    const slot = this;
    this.entry = function (...args) {
      return Reflect.apply(slot.#current.implementation, this, args);
    };
    Object.freeze(this);
  }

  pin() { return this.#current; }

  apply(generation, mode, variant, previous = this.#current.active) {
    if (!Number.isInteger(generation) || generation <= this.#current.generation || generation > 2147483647 ||
        !Number.isInteger(variant) || variant < 0 || variant >= this.#table.length ||
        !Number.isInteger(previous) || previous < 0 || previous >= this.#table.length ||
        !['off', 'observe', 'enforce'].includes(mode) || (mode === 'off') !== (variant === 0)) {
      throw new RangeError('invalid method revision');
    }
    const active = mode === 'observe' ? previous : variant;
    return this.#current = Object.freeze({generation, mode, variant, active, implementation: this.#table[active]});
  }
}

module.exports = { MethodSlot };
