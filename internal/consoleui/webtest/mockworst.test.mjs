// The mock's worst-case dataset (--worst on) changes display text only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { worstCase, WORST_STRINGS } from '../devserver/mock-worst.mjs';

test('worst case swaps display text and leaves ids, enums and numbers alone', () => {
  const body = { events: [
    { id: 'abc', seq: 3, classification: 'interaction', summary: 'auth publickey', sensor: { id: 'ssh-1', kind: 'ssh' }, node: { id: 'n1', name: 'edge-1' } },
    { id: 'def', seq: 4, classification: 'canary_invocation', summary: 'GET /', severity: 'high' },
  ], total_matched: 2 };
  const out = worstCase(body);
  assert.equal(out.events[0].id, 'abc');
  assert.equal(out.events[0].sensor.id, 'ssh-1');
  assert.equal(out.events[1].severity, 'high');
  assert.equal(out.total_matched, 2);
  assert.ok(WORST_STRINGS.includes(out.events[0].summary));
  assert.notEqual(out.events[0].summary, out.events[1].summary, 'neighbouring rows differ');
  assert.equal(body.events[0].summary, 'auth publickey', 'the input is not mutated');
  // Empty strings stay empty: "missing" is a different case from "long".
  assert.equal(worstCase({ title: '' }).title, '');
});
