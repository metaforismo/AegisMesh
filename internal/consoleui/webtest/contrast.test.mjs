// Measured contrast, from the token file itself. Every pair the design
// system relies on is computed with the WCAG 2 formula in both themes, so a
// token edit that breaks AA fails here instead of in a screenshot review.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const css = await readFile(new URL('../static/assets/css/tokens.css', import.meta.url), 'utf8');

function block(source, opener) {
  const start = source.indexOf(opener);
  assert.ok(start >= 0, `missing ${opener}`);
  let depth = 0;
  for (let i = source.indexOf('{', start); i < source.length; i++) {
    if (source[i] === '{') depth++;
    else if (source[i] === '}' && --depth === 0) return source.slice(start, i + 1);
  }
  throw new Error(`unterminated ${opener}`);
}

function hexTokens(text) {
  const out = {};
  for (const m of text.matchAll(/(--[a-z0-9-]+):\s*(#[0-9a-f]{6})\b/gi)) out[m[1]] = m[2].toLowerCase();
  return out;
}

const light = hexTokens(block(css, ':root {'));
const dark = hexTokens(block(css, ':root[data-theme="dark"]'));
const darkMedia = hexTokens(block(block(css, '@media screen and (prefers-color-scheme: dark)'), ':root:not([data-theme="light"])'));

function luminance(hex) {
  const n = parseInt(hex.slice(1), 16);
  return [n >> 16, (n >> 8) & 255, n & 255]
    .map((v) => { const c = v / 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; })
    .reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i], 0);
}
export function ratio(a, b) {
  const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

const TEXT = 4.5;
const UI = 3;
const SURFACES = ['--color-surface', '--color-surface-2', '--color-canvas'];
// Where marks are drawn: every surface and the lanes of the drawing.
const GROUNDS = [...SURFACES, '--color-well'];
// [foreground, background(s), minimum, what]
const PAIRS = [
  ...['--color-ink', '--color-ink-2', '--color-ink-3', '--color-accent'].map((fg) => [fg, SURFACES, TEXT, 'text']),
  ['--color-ink-3', ['--color-surface-3', '--color-accent-soft'], TEXT, 'muted text on hover and selected rows'],
  ['--color-ink', ['--color-well', '--color-accent-soft', '--color-surface-3'], TEXT, 'text on lanes and selected rows'],
  ['--color-ink-2', ['--color-well', '--color-accent-soft', '--color-surface-3'], TEXT, 'secondary text on lanes and selected rows'],
  ['--color-canvas', ['--color-ink'], TEXT, 'toasts, the tour and the notice bar (inverted)'],
  ['--color-accent', ['--color-accent-soft'], TEXT, 'selected palette row'],
  ['--color-accent', ['--color-surface-3', '--color-canvas', '--color-surface'], UI, 'the underline under the current page or tab'],
  ['--color-accent-ink', ['--color-accent'], TEXT, 'primary button label'],
  ['--color-evidence-ink', ['--color-evidence-bg'], TEXT, 'evidence text'],
  ['--color-ok', ['--color-ok-soft'], TEXT, 'badge'],
  ['--color-warn', ['--color-warn-soft'], TEXT, 'badge'],
  ['--color-danger', ['--color-danger-soft'], TEXT, 'badge'],
  ['--color-info', ['--color-info-soft'], TEXT, 'badge'],
  ['--color-danger', ['--color-surface'], TEXT, 'error text'],
  ['--color-focus', SURFACES, UI, 'focus ring'],
  ['--color-border-strong', SURFACES, UI, 'control edges'],
  ...['info', 'low', 'medium', 'high', 'critical'].map((s) => [`--sev-${s}`, ['--color-surface', '--color-surface-2', '--color-canvas', '--sev-track'], UI, 'severity meter fill']),
  ...['interaction', 'canary', 'signal'].map((c) => [`--class-${c}`, GROUNDS, UI, 'classification glyph and series']),
  ...['--track-quiet', '--track-medium', '--sev-high', '--sev-critical'].map((c) => [c, GROUNDS, UI, 'a track']),
];

for (const [name, theme] of [['light', light], ['dark', dark]]) {
  test(`contrast (${name}): every relied-on pair meets WCAG AA`, () => {
    const failures = [];
    for (const [fg, bgs, min, what] of PAIRS) {
      for (const bg of bgs) {
        assert.ok(theme[fg] && theme[bg], `${name}: ${fg} or ${bg} is not a hex token`);
        const r = ratio(theme[fg], theme[bg]);
        if (r < min) failures.push(`${fg} on ${bg} (${what}): ${r.toFixed(2)}:1 < ${min}:1`);
      }
    }
    assert.deepEqual(failures, []);
  });
}

// Colour-vision check of the three series: simulated with the Machado (2009)
// matrices at full severity and compared in OKLab. Shape is the second cue,
// so this guards against a palette edit that makes two of them alike, not
// against needing the shapes.
const SIM = {
  protan: [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]],
  deutan: [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.01182, 0.04294, 0.968881]],
  tritan: [[1.255528, -0.076749, -0.178779], [-0.078411, 0.930809, 0.147602], [0.004733, 0.691367, 0.3039]],
};
const linear = (hex) => {
  const n = parseInt(hex.slice(1), 16);
  return [n >> 16, (n >> 8) & 255, n & 255].map((v) => { const c = v / 255; return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; });
};
const apply = (m, v) => m.map((r) => r.reduce((s, c, i) => s + c * v[i], 0));
function oklab(v) {
  const [l, m, s] = [[0.4122214708, 0.5363325363, 0.0514459929], [0.2119034982, 0.6806995451, 0.1073969566], [0.0883024619, 0.2817188376, 0.6299787005]]
    .map((r) => Math.cbrt(Math.max(0, r.reduce((a, c, i) => a + c * v[i], 0))));
  return [0.2104542553 * l + 0.793617785 * m - 0.0040720468 * s, 1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s, 0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s];
}
const deltaE = (a, b) => 100 * Math.hypot(...oklab(a).map((x, i) => x - oklab(b)[i]));
for (const [name, theme] of [['light', light], ['dark', dark]]) {
  test(`series (${name}): the three classes stay apart for colour-blind readers`, () => {
    const c = ['interaction', 'canary', 'signal'].map((k) => linear(theme[`--class-${k}`]));
    for (const [a, b] of [[0, 1], [0, 2], [1, 2]]) {
      assert.ok(deltaE(c[a], c[b]) >= 12, `normal vision ${a}-${b}: ${deltaE(c[a], c[b]).toFixed(1)}`);
      for (const [kind, m] of Object.entries(SIM)) assert.ok(deltaE(apply(m, c[a]), apply(m, c[b])) >= 6, `${kind} ${a}-${b}: ${deltaE(apply(m, c[a]), apply(m, c[b])).toFixed(1)}`);
    }
  });
}

test('the media-query dark theme and the explicit dark theme are the same palette', () => {
  assert.deepEqual(darkMedia, dark);
});

test('print never inherits the dark palette', () => {
  // Both dark blocks sit inside screen-only media queries.
  assert.doesNotMatch(css, /@media \(prefers-color-scheme: dark\)/);
  const explicit = css.indexOf(':root[data-theme="dark"]');
  assert.match(css.slice(css.lastIndexOf('@media', explicit), explicit), /^@media screen \{\s*$/);
});

test('ratio matches published reference values', () => {
  assert.equal(ratio('#000000', '#ffffff').toFixed(2), '21.00');
  assert.equal(ratio('#767676', '#ffffff').toFixed(2), '4.54');
});
