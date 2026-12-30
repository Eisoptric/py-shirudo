'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { GuardSlot } = require('./index.cjs');
const { registerPayment } = require('./payment-example.cjs');

function rule(generation, mode = 'enforce', limit = 6, prefix = 'No') {
  return { generation, mode, limit, prefix };
}

test('immutable, strictly monotone, and atomic rejection of bad updates', () => {
  const slot = new GuardSlot();
  assert.equal(slot.pin().generation, 0);
  assert.equal(slot.pin().mode, 'off');
  const config = rule(4);
  const old = slot.apply(config);
  config.limit = 2;
  assert.equal(old.limit, 6);
  assert.throws(() => { old.mode = 'off'; }, TypeError);
  for (const update of [
    ...[0, 3, 4, -1, 4.5, '5', NaN, true, 2147483648].map(g => rule(g)),
    ...[0, -1, 2.3, 4097, '10', NaN].map(l => rule(5, 'observe', l)),
    ...['-', 'A\n', 'Aa3', '', 'a'.repeat(17), '中文', 2].map(p => rule(5, 'enforce', 5, p)),
    rule(5, 'off', 0, 'No'), rule(5, 'off', 1, '-'), rule(5, 'Off'), rule(5, 'observe '),
  ]) {
    assert.throws(() => slot.apply(update));
    assert.equal(slot.pin(), old);
  }
  const max = slot.apply(rule(2147483647, 'enforce', 4096, 'a'.repeat(16)));
  assert.equal(max.generation, 2147483647);
  assert.equal(max.limit, 4096);
});

test('decision is case sensitive, counts UTF-8 bytes, and contains no original data', () => {
  const slot = new GuardSlot();
  const original = slot.pin();
  const snapshot = slot.apply(rule(1));
  assert.equal(original.decide('No').decision, 'pass');
  assert.equal(snapshot.decide('no').decision, 'pass');
  assert.equal(snapshot.decide('No').decision, 'blocked');
  assert.equal(snapshot.decide('中文').decision, 'pass');
  assert.equal(snapshot.decide('中文!').decision, 'blocked');
  assert.equal(snapshot.decide('🌱ab').decision, 'pass');
  assert.deepEqual(snapshot.decide('🌱abc'), { generation: 1, mode: 'enforce', decision: 'blocked' });
});

test('same handler reference, receiver, exact values, and no repeated calls after withdrawal', () => {
  const slot = new GuardSlot();
  const untouched = Object.freeze({ label: 'No' });
  const owner = { calls: 0 };
  const events = [];
  const f = slot.wrap(function (a, b) {
    assert.equal(this, owner);
    assert.equal(a, untouched);
    assert.equal(b, 10);
    this.calls++;
    return a;
  }, {
    label: x => x.label,
    onBlocked(decision, a) {
      assert.equal(this, owner);
      assert.equal(a, untouched);
      return decision.decision;
    },
    onDecision: record => events.push(record),
  });
  const retained = f.bind(owner);
  slot.apply(rule(1, 'observe'));
  assert.equal(retained(untouched, 10), untouched);
  slot.apply(rule(2));
  assert.equal(retained(untouched, 10), 'blocked');
  slot.apply(rule(3, 'off', 0, '-'));
  assert.equal(retained(untouched, 10), untouched);
  assert.equal(owner.calls, 2);
  assert.deepEqual(events.map(e => e.decision), ['would_block', 'blocked', 'pass']);
});

test('captures the snapshot before a re-entrant update', () => {
  const slot = new GuardSlot();
  const records = [];
  const f = slot.wrap(x => x, {
    label(x) {
      if (slot.pin().generation === 0) slot.apply(rule(1));
      return x;
    },
    onBlocked: () => false,
    onDecision: r => records.push(r.generation),
  });
  assert.equal(f('No'), 'No');
  assert.equal(f('No'), false);
  assert.deepEqual(records, [0, 1]);
});

test('throwing observers do not replace the original error, synchronously or asynchronously', async () => {
  const slot = new GuardSlot();
  const expected = new Error('synthetic');
  slot.apply(rule(1, 'observe'));
  const handlers = {
    label: () => 'No',
    onBlocked: () => assert.fail('expected observe'),
    onDecision() { throw new Error('offline'); },
  };
  const sync = slot.wrap(() => { throw expected; }, handlers);
  assert.throws(sync, err => err === expected);
  const promise = Promise.reject(expected);
  const asyncCall = slot.wrap(() => promise, {
    ...handlers,
    onDecision: async () => { throw new Error('offline'); },
  });
  assert.equal(asyncCall(), promise);
  await assert.rejects(promise, err => err === expected);
});

test('payment example preserves a pending Promise across an independent new decision', async () => {
  const slot = new GuardSlot();
  const records = [];
  let complete;
  const pending = new Promise(resolve => { complete = resolve; });
  const fake = { calls: 0, charge() { this.calls++; return pending; } };
  const handle = registerPayment(slot, fake, {
    selectLabel: request => request.label,
    reject: async () => 'declined',
    record: r => records.push(r),
  });
  const request = Object.freeze({ label: 'No' });
  slot.apply(rule(1, 'observe'));
  const a = handle(request);
  assert.equal(a, pending);
  slot.apply(rule(2));
  assert.equal(await handle(request), 'declined');
  assert.equal(fake.calls, 1);
  complete('ok');
  assert.equal(await a, 'ok');
  assert.deepEqual(records.map(r => r.generation), [1, 2]);
});

test('callback path completes each request exactly once, including in-flight work', async () => {
  const slot = new GuardSlot();
  const done = [];
  const f = slot.wrap((label, callback) => queueMicrotask(() => callback('original')), {
    label: s => s,
    onBlocked: (record, label, cb) => cb(record.decision),
  });
  const retained = f;
  retained('No', value => done.push(value));
  slot.apply(rule(1));
  retained('No', value => done.push(value));
  await Promise.resolve();
  assert.deepEqual(done, ['blocked', 'original']);
});
