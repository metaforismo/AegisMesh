// The JSON view of an envelope: tokens that rebuild the text exactly.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { jsonTokens, tokensToText } from '../static/assets/js/lib/json.js';

test('jsonTokens reproduces JSON.stringify exactly', () => {
  const v = { a: [1, 'two', null, true, { b: '</script><x>' }], e: {}, f: [], 'k"ey': -1.5e3 };
  const { tokens, truncated } = jsonTokens(v);
  assert.equal(truncated, false);
  assert.equal(tokensToText(tokens), JSON.stringify(v, null, 2));
  assert.ok(tokens.some((t) => t.type === 'key' && t.text === '"k\\"ey"'));
});
