'use strict';

// Read only the function declaration inside the pinned payment image.
// Its application entry point is never imported or executed.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const source = fs.readFileSync('/usr/src/app/index.js', 'utf8');
const start = 'async function chargeServiceHandler(call, callback) {';
const begin = source.indexOf(start);
const end = source.indexOf('\n}', begin) + 2;
assert.ok(begin !== -1 && end > begin, 'Unexpected 2.2.0 handler boundary');
assert.equal(source.lastIndexOf(start), begin, 'Expected one RPC handler');
const handler = source.slice(begin, end);
assert.ok(handler.includes('await charge.charge(call.request)'));
assert.ok(handler.includes('callback(null, response)'));
assert.ok(handler.includes('callback(err)'));
assert.ok(!/\brequire\b|\bimport\b|\bserver\b/.test(handler));

process.stdout.write([
  '// Copyright The OpenTelemetry Authors',
  '// SPDX-License-Identifier: Apache-2.0',
  "'use strict';",
  'function compose({ charge, logger, opentelemetry }) {',
  handler,
  'return chargeServiceHandler;',
  '}',
  "process.exitCode = 1;",
  "require('/adapter/otel/verify.cjs')(compose).then(() => { process.exitCode = 0; }, () => {",
  "  console.error('Payment RPC conformance failed'); process.exitCode = 1;",
  '});',
  '',
].join('\n'));
