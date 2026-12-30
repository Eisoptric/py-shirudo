'use strict';

const assert = require('node:assert/strict');
const { GuardSlot } = require('../index.cjs');
const { MethodSlot } = require('../method.cjs');
const { registerPayment } = require('../payment-example.cjs');

// The only subject is the original RPC handler declaration. Every dependency
// it references is a local test double. There is no transport or payment client.
module.exports = async function verify(compose) {
  const pid = process.pid;
  const slot = new GuardSlot();
  const records = [];
  const refused = new Error('Test rule declined this label');
  const reply = Object.freeze({ result: 'local-fixture' });
  let resume;
  let calls = 0;
  let attributes = 0;
  let warnings = 0;
  let errors = 0;
  let callbacks = 0;
  const fake = {
    charge(request) {
      assert.equal(this, fake);
      calls++;
      if (request.defer) return new Promise(resolve => { resume = () => resolve(reply); });
      return Promise.resolve(reply);
    },
  };
  const alternative = Object.freeze({result: 'replacement-fixture'});
  const method = new MethodSlot(fake.charge, async function () {
    assert.equal(this, fake);
    return alternative;
  });
  fake.charge = method.entry;
  const guarded = registerPayment(slot, fake, {
    selectLabel: req => req.label,
    reject: async () => { throw refused; },
    record: event => records.push(event),
  });
  const span = {
    setAttributes(fields) {
      // Prove execution of the upstream handler's ordinary amount formatting.
      assert.equal(fields['app.payment.amount'], '9.50');
      attributes++;
    },
    recordException(error) { assert.equal(error, refused); },
    setStatus(status) { assert.equal(status.code, 2); errors++; },
  };
  const handler = compose({
    charge: Object.freeze({ charge: guarded }),
    logger: { info() {}, warn() { warnings++; } },
    opentelemetry: { trace: { getActiveSpan: () => span }, SpanStatusCode: { ERROR: 2 } },
  });

  function invoke(label, generation, decision, defer = false, expected = reply) {
    const request = Object.freeze({
      label, defer, amount: Object.freeze({ units: 9, nanos: 500000000 }),
    });
    const before = calls;
    const sequence = records.length;
    const returned = [];
    const done = handler({ request }, (err, result) => {
      returned.push([err, result]);
      callbacks++;
    });
    assert.equal(records.length, sequence + 1);
    assert.equal(records[sequence].generation, generation);
    assert.equal(records[sequence].decision, decision);
    assert.equal(calls - before, decision === 'blocked' || expected === alternative ? 0 : 1);
    if (defer) assert.equal(returned.length, 0);
    return done.then(() => {
      assert.equal(process.pid, pid);
      assert.equal(returned.length, 1);
      const [err, result] = returned[0];
      assert.equal(err, decision === 'blocked' ? refused : null);
      assert.equal(result, decision === 'blocked' ? undefined : expected);
    });
  }

  await invoke('Amber', 0, 'pass');
  slot.apply({ generation: 1, mode: 'observe', limit: 64, prefix: 'Amber' });
  await invoke('Amber', 1, 'would_block');
  slot.apply({ generation: 2, mode: 'enforce', limit: 64, prefix: 'Amber' });
  await invoke('Amber', 2, 'blocked');
  const inFlight = invoke('Blue', 2, 'pass', true);
  assert.equal(typeof resume, 'function');
  slot.apply({ generation: 3, mode: 'enforce', limit: 64, prefix: 'Blue' });
  await invoke('Blue', 3, 'blocked');
  await invoke('Amber', 3, 'pass');
  assert.equal(callbacks, 5);
  resume();
  await inFlight;
  slot.apply({ generation: 4, mode: 'off', limit: 0, prefix: '-' });
  await invoke('Blue', 4, 'pass');
  assert.equal(calls, 5);
  assert.equal(callbacks, 7);
  assert.equal(attributes, callbacks);
  assert.equal(warnings, 2);
  assert.equal(errors, 2);
  assert.equal(handler.name, 'chargeServiceHandler');
  method.apply(1, 'observe', 1);
  const oldCall = invoke('Blue', 4, 'pass', true);
  method.apply(2, 'enforce', 1);
  await invoke('Blue', 4, 'pass', false, alternative);
  resume();
  await oldCall;
  method.apply(3, 'off', 0);
  await invoke('Blue', 4, 'pass');
  assert.equal(calls, 7);
  assert.equal(callbacks, 10);
  console.log(JSON.stringify({
    handler: handler.name, node: process.version, pid, sameProcess: true,
    generations: records.map(r => r.generation), decisions: records.map(r => r.decision),
    callbacks, amountAttributes: attributes, fakeProviderCalls: calls, refusals: warnings,
    inFlightPreserved: true, transactionCount: 0, network: 'none',
    method: {calls: 3, replaced: true, restored: true},
  }));
};
