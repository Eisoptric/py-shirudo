'use strict';

// One immutable snapshot per call, one slot per explicit application entry point.
class Snapshot {
  constructor(generation, mode, limit, prefix) {
    this.generation = generation;
    this.mode = mode;
    this.limit = limit;
    this.prefix = prefix;
    Object.freeze(this);
  }

  decide(label) {
    if (typeof label !== 'string') throw new TypeError('Expected a string label');
    const matched = this.mode !== 'off' &&
      (label.startsWith(this.prefix) || Buffer.byteLength(label, 'utf8') > this.limit);
    const decision = !matched ? 'pass' : this.mode === 'observe' ? 'would_block' : 'blocked';
    return Object.freeze({ generation: this.generation, mode: this.mode, decision });
  }

  invoke(label, original, onBlocked, onDecision) {
    const record = this.decide(label);
    if (onDecision) {
      // Telemetry never owns the application completion path.
      try {
        const result = onDecision(record);
        if (result && typeof result.then === 'function') Promise.resolve(result).catch(() => {});
      } catch { /* The caller still receives the original result or exception. */ }
    }
    return record.decision === 'blocked' ? onBlocked(record) : original();
  }
}

Object.freeze(Snapshot.prototype);

class GuardSlot {
  #current = new Snapshot(0, 'off', 0, '-');

  pin() {
    return this.#current;
  }

  // The embedding controller verifies and scopes artifacts before calling this.
  // One synchronous reference store publishes the complete state in this isolate.
  apply({ generation, mode, limit, prefix }) {
    if (!Number.isInteger(generation) || generation < 1 || generation > 2147483647 ||
        generation <= this.#current.generation) {
      throw new RangeError('Expected a newer generation');
    }
    if (mode === 'off') {
      if (limit !== 0 || prefix !== '-') throw new TypeError('Invalid withdrawal');
    } else if ((mode !== 'observe' && mode !== 'enforce') ||
               !Number.isInteger(limit) || limit < 1 || limit > 4096 ||
               typeof prefix !== 'string' || !prefix.length || prefix.length > 16 ||
               /[^a-zA-Z]/.test(prefix)) {
      throw new TypeError('Invalid guard');
    }
    this.#current = new Snapshot(generation, mode, limit, prefix);
    return this.#current;
  }

  wrap(original, { label, onBlocked, onDecision }) {
    if ([original, label, onBlocked].some(fn => typeof fn !== 'function') ||
        (onDecision !== undefined && typeof onDecision !== 'function')) {
      throw new TypeError('Expected callables');
    }
    const slot = this;
    // Do not make this wrapper async. Preserve a returned Promise by identity
    // and propagate a synchronous exception synchronously.
    return function guarded(...args) {
      const captured = slot.pin();
      return captured.invoke(
        Reflect.apply(label, this, args),
        () => Reflect.apply(original, this, args),
        record => Reflect.apply(onBlocked, this, [record, ...args]),
        onDecision,
      );
    };
  }
}

exports.GuardSlot = GuardSlot;
