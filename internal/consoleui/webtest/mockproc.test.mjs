import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { startMock } from './mockproc.mjs';

test('mocks started together each get their own port and answer on it', async () => {
  const bases = await Promise.all([startMock(), startMock(), startMock('--auth', 'oidc')]);
  assert.equal(new Set(bases).size, bases.length);
  for (const base of bases) assert.equal((await fetch(`${base}/api/v1/meta`)).status, 200, base);
});

test('a mock that cannot start is an error at once, with its reason', async () => {
  const began = Date.now();
  await assert.rejects(startMock('--fleet', 'nonsense'), /exited with 1: [\s\S]*--fleet must be/);
  assert.ok(Date.now() - began < 25000, 'it did not wait for the time limit');
});

test('no test file starts the mock on a port of its own choosing', () => {
  const dir = new URL('./', import.meta.url);
  for (const name of readdirSync(dir).filter((n) => n.endsWith('.test.mjs') && n !== 'mockproc.test.mjs')) {
    assert.doesNotMatch(readFileSync(new URL(name, dir), 'utf8'), /node:child_process/, name);
  }
});
