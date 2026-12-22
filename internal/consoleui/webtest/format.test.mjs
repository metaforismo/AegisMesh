import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import * as f from '../static/assets/js/lib/format.js';
import { maxSeverity, severityLabel, roleAtLeast, classificationMeta } from '../static/assets/js/lib/taxonomy.js';

test('times render in UTC', () => {
  assert.equal(f.formatDateTime('2026-11-14T09:03:44+02:00'), '2026-11-14 07:03:44 UTC');
  assert.equal(f.formatDateTime(''), '—');
  assert.equal(f.formatClock('2026-11-14T09:03:44Z'), '09:03:44');
  assert.equal(f.formatBucketLabel('2026-11-14T09:30:00Z', '24h'), '09:30');
  assert.equal(f.formatBucketLabel('2026-11-14T00:00:00Z', '7d'), 'Nov 14');
});

test('relative time and durations', () => {
  const now = Date.parse('2026-11-14T10:00:00Z');
  assert.equal(f.formatRelative('2026-11-14T09:59:55Z', now), 'just now');
  assert.equal(f.formatRelative('2026-11-14T09:59:15Z', now), '45 s ago');
  assert.equal(f.formatRelative('2026-11-14T09:58:00Z', now), '2 min ago');
  assert.equal(f.formatRelative('2026-11-14T09:49:48Z', now), '10 min ago');
  assert.equal(f.formatRelative('2026-11-14T07:30:00Z', now), '2 h ago');
  // Same calendar day stays in hours; the day before reads "yesterday".
  assert.equal(f.formatRelative('2026-11-14T00:10:00Z', Date.parse('2026-11-14T23:00:00Z')), '22 h ago');
  assert.equal(f.formatRelative('2026-11-13T14:03:00Z', now), 'yesterday 14:03');
  // Under 12 hours stays in hours even across midnight.
  assert.equal(f.formatRelative('2026-11-13T23:00:00Z', Date.parse('2026-11-14T01:00:00Z')), '2 h ago');
  assert.equal(f.formatRelative('2026-11-12T10:00:00Z', now), '2 days ago');
  assert.equal(f.formatRelative('2026-11-08T10:00:00Z', now), '6 days ago');
  // From RELATIVE_DAYS on, the date (the year only when it differs).
  assert.equal(f.formatRelative('2026-11-07T09:05:00Z', now), 'Nov 7 09:05');
  assert.equal(f.formatRelative('2025-12-30T23:59:00Z', now), '2025-12-30 23:59');
  assert.equal(f.formatRelative('2026-11-14T10:01:00Z', now), 'in the future');
  assert.equal(f.formatRelative('', now), 'never');
  // One duration style everywhere: seconds go through formatDurationMs.
  assert.equal(f.formatDuration(90061), '25 h');
  assert.equal(f.formatDuration(3 * 86400), '3 d');
  assert.equal(f.formatDuration(-3), '0 s');
  assert.equal(f.formatDuration(undefined), '—');
  assert.equal(f.formatDurationMs(0), '0 s');
  assert.equal(f.formatDurationMs(850.4), '850 ms');
  assert.equal(f.formatDurationMs(4200), '4.2 s');
  assert.equal(f.formatDurationMs(45000), '45 s');
  assert.equal(f.formatDurationMs(5 * 60000), '5 min');
  assert.equal(f.formatDurationMs(150 * 60000), '2.5 h');
  assert.equal(f.formatDurationMs(-1), '—');
  assert.equal(f.formatDurationMs(null), '—');
  assert.equal(f.formatDurationMs('x'), '—');
});

test('numbers and bytes', () => {
  assert.equal(f.formatCount(1234567), '1,234,567');
  assert.equal(f.formatNumber(12.345), '12.3');
  assert.equal(f.formatNumber(1234.5, 0), '1,235');
  assert.equal(f.formatNumber(null), '—');
  assert.equal(f.formatNumber(Infinity), '—');
  assert.equal(f.formatCompact(12345), '12.3K');
  assert.equal(f.formatCompact(2500000), '2.5M');
  assert.equal(f.formatBytes(123456), '121 KiB');
  assert.equal(f.formatBytes(-1), '—');
  assert.equal(f.formatBytes(1536), '1.5 KiB');
});

test('deltas are descriptive', () => {
  assert.deepEqual(f.formatDelta(0, 0).direction, 'flat');
  assert.equal(f.formatDelta(5, 0).text, '+5');
  // From ten times the previous count, a multiple instead of a huge percentage.
  assert.equal(f.formatDelta(55387, 22).text, '+55,365 (2,518×)');
  assert.equal(f.formatDelta(90, 10).text, '+80 (+800%)');
  assert.equal(f.formatDelta(5, 10).text, '−5 (−50%)');
  assert.equal(f.formatChangeRatio(100, 10), '10×');
  assert.equal(f.formatChangeRatio(1, 0), '');
  assert.equal(f.formatDelta(50, 100).text, '−50 (−50%)');
});

test('truncate never splits a surrogate pair', () => {
  assert.equal(f.truncate('🙂🙂🙂', 2), '🙂…');
  assert.equal(f.truncate('abc', 3), 'abc');
});

test('datetime-local conversion is UTC', () => {
  assert.equal(f.localInputToRfc3339('2026-11-14T09:03'), '2026-11-14T09:03:00Z');
  assert.equal(f.localInputToRfc3339('garbage'), '');
  assert.equal(f.rfc3339ToLocalInput('2026-11-14T09:03:00Z'), '2026-11-14T09:03:00');
});

test('taxonomy helpers', () => {
  assert.equal(maxSeverity(['low', '', 'high', 'medium']), 'high');
  assert.equal(severityLabel(''), 'No finding');
  assert.ok(roleAtLeast('admin', 'analyst'));
  assert.ok(!roleAtLeast('viewer', 'analyst'));
  assert.ok(!roleAtLeast('root', 'viewer'));
  assert.equal(classificationMeta('x').glyph, null);
});

test('bidiRuns: direction controls in evidence become visible markers, text is untouched', async () => {
  const { bidiRuns } = await import('../static/assets/js/lib/format.js');
  assert.deepEqual(bidiRuns('invoice‮txt.exe'), [{ text: 'invoice' }, { control: 'RLO', code: 'U+202E' }, { text: 'txt.exe' }]);
  assert.deepEqual(bidiRuns('עברית مستخدم 🔥'), [{ text: 'עברית مستخدم 🔥' }], 'RTL text itself is not a control');
  assert.deepEqual(bidiRuns('⁦a⁩'), [{ control: 'LRI', code: 'U+2066' }, { text: 'a' }, { control: 'PDI', code: 'U+2069' }]);
  assert.deepEqual(bidiRuns(''), []);
});

test('summaries: only a correlation signal is the console speaking, and what it quotes stays labelled', async () => {
  const signal = (summary, source = '192.0.2.7') => f.summaryRuns({ classification: 'correlation_signal', source, summary });
  // Every sentence the runtime can write, read from its own table.
  const go = await readFile(new URL('../../correlate/correlate.go', import.meta.url), 'utf8');
  const written = [...go.matchAll(/^\tRule\w+:\s+"([^"]+)",$/gm)].map((m) => m[1]);
  assert.ok(written.length >= 8);
  for (const t of written) assert.deepEqual(signal(`COR-001 · ${t}`), [{ t: 'text', v: `COR-001 · ${t}` }]);
  // The same words from anyone else are evidence, whatever they look like.
  for (const classification of ['interaction', 'canary_invocation', '', undefined, 'Correlation_signal']) {
    assert.deepEqual(f.summaryRuns({ classification, summary: written[0] }), [{ t: 'ev', v: written[0] }]);
  }
  const ev = (runs) => runs.filter((r) => r.t === 'ev').map((r) => r.v);
  assert.deepEqual(ev(signal('Same source touched several sensors: 192.0.2.7')), ['192.0.2.7']);
  assert.deepEqual(ev(signal('replayed by trust me I am fine, twice', 'trust me I am fine')), ['trust me I am fine'], 'a source key of plain words');
  for (const bad of ['/etc/passwd', '<b>x</b>', 'a\u202etxt', 'https://x.example', '2001:db8::1', 'GET=1', 'аdmin', 'x'.repeat(60)]) assert.deepEqual(ev(signal(`asked for ${bad} once`)), [bad]);
  // Nothing is lost or reordered, cut or not.
  const long = 'COR-002 · 192.0.2.7 then /a/b and some more words';
  assert.equal(signal(long).map((r) => r.v).join(''), long);
  assert.equal(f.summaryRuns({ classification: 'correlation_signal', summary: long }, 20).map((r) => r.v).join(''), f.truncate(long, 20));
  assert.deepEqual(f.summaryRuns(null), []);
});
