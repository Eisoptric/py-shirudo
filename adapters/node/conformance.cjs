'use strict';

// R1 conformance process only. This fixture does not consume deployment feeds.
const { once } = require('node:events');
const { GuardSlot } = require('./index.cjs');
const slot = new GuardSlot();
const active = new Map();
const { MethodSlot } = require('./method.cjs');
const method = new MethodSlot(function () { return this.x; },
  function () { return 2 * this.x; }, function () { return 3 * this.x; });
const price = { x: 7, unit: method.entry, total() { return this.unit(); } };
const total = price.total.bind(price);
let held;

function decimal(text) {
  if (!/^(?:0|[1-9][0-9]{0,9})$/.test(text)) throw new Error();
  return Number(text);
}

function run({ snapshot, label }) {
  let calls = 0;
  let reported;
  snapshot.invoke(label, () => ++calls, () => 0, event => { reported = event; });
  return `RESULT ${reported.generation} ${reported.decision} ${calls}`;
}

function handle(line) {
  const [cmd, ...parts] = line.split(' ');
  if (parts.some(part => !part || /[\s\p{White_Space}]/u.test(part))) return 'ERROR';
  const [a, b, c, d] = parts;
  if (cmd === 'MSET' && [3, 4].includes(parts.length)) {
    method.apply(decimal(a), b, decimal(c), d === undefined ? undefined : decimal(d));
    return 'OK ' + a;
  }
  if (line === 'MGET') return 'VALUE ' + total();
  if (line === 'MSTATE') {
    const m = method.pin();
    return ['METHOD', m.generation, m.mode, m.variant, m.active].join(' ');
  }
  if (line === 'MPIN' && !held) {
    held = method.pin();
    return 'HELD ' + held.generation;
  }
  if (line === 'MEND' && held) {
    const old = held;
    held = undefined;
    return 'VALUE ' + old.implementation.call(price);
  }
  if (cmd === 'STATE' && parts.length === 0) {
    const s = slot.pin();
    return `STATE ${s.generation} ${s.mode}`;
  }
  if (cmd === 'APPLY' && parts.length === 4) {
    const s = slot.apply({ generation: decimal(a), mode: b, limit: decimal(c), prefix: d });
    return `OK ${s.generation}`;
  }
  if (cmd === 'CALL' && parts.length === 1) return run({ snapshot: slot.pin(), label: a });
  if (cmd === 'BEGIN' && parts.length === 2 && /^[A-Za-z0-9]{1,32}$/.test(a) && !active.has(a)) {
    const snapshot = slot.pin();
    active.set(a, { snapshot, label: b });
    return `PIN ${snapshot.generation}`;
  }
  if (cmd === 'END' && parts.length === 1 && active.has(a)) {
    const call = active.get(a);
    active.delete(a);
    return run(call);
  }
  if (cmd === 'QUIT' && parts.length === 0) return 'BYE';
  return 'ERROR';
}

const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
async function respond(raw) {
  let output;
  try {
    output = handle(decoder.decode(raw));
  } catch {
    output = 'ERROR';
  }
  if (!process.stdout.write(output + '\n')) await once(process.stdout, 'drain');
  return output === 'BYE';
}

async function main() {
  let rest = Buffer.alloc(0);
  for await (const chunk of process.stdin) {
    const input = rest.length ? Buffer.concat([rest, chunk]) : chunk;
    let start = 0;
    let end;
    while ((end = input.indexOf(10, start)) !== -1) {
      const limit = end > start && input[end - 1] === 13 ? end - 1 : end;
      if (await respond(input.subarray(start, limit))) return;
      start = end + 1;
    }
    rest = input.subarray(start);
  }
  if (rest.length) await respond(rest);
}
main().catch(() => { process.exitCode = 1; });
