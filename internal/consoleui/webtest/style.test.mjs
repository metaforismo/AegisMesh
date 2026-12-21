// The visual language as rules a stylesheet edit can break: one family
// through tokens, no text under 12px, the evidence label's colour used for
// evidence alone, no shadows or outlines on resting areas, every token that
// is used is defined, and no caps or gradients as decoration.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { rules, stripComments, splitTop } from './cssrules.mjs';

const FILES = ['tokens.css', 'base.css', 'components.css', 'app.css'];
const CSS = Object.fromEntries(FILES.map((f) => [f, readFileSync(new URL(`../static/assets/css/${f}`, import.meta.url), 'utf8')]));
const ALL = FILES.flatMap((f) => rules(CSS[f]).map((r) => ({ ...r, file: f })));
const decls = ALL.flatMap((r) => r.decls.map((d) => ({ ...d, rule: r, at: `${r.file} ${r.selector}` })));
const print = (r) => r.context.some((c) => c.includes('print'));

test('every custom property that is used is defined', () => {
  const defined = new Set(decls.filter((d) => d.prop.startsWith('--')).map((d) => d.prop));
  const missing = new Set();
  for (const f of FILES) for (const m of stripComments(CSS[f]).matchAll(/var\((--[a-z0-9-]+)(,)?/g)) if (!defined.has(m[1]) && !m[2]) missing.add(m[1]);
  assert.deepEqual([...missing], []);
});

test('type: families only through tokens, one sans family, nothing under 12px', () => {
  for (const d of decls) {
    if (d.prop === 'font-family' && d.rule.selector !== '@font-face' && !/@font-face/.test(d.rule.context.join())) assert.match(d.value, /^var\(--font-(sans|display|mono)\)$/, `${d.at}: ${d.value}`);
    if (d.prop === 'font-size' && !print(d.rule)) {
      const m = /^([\d.]+)(rem|px)$/.exec(d.value);
      if (m) assert.ok(Number(m[1]) * (m[2] === 'rem' ? 16 : 1) >= 12, `${d.at}: ${d.value}`);
    }
    if (d.prop === 'text-transform') assert.notEqual(d.value, 'uppercase', d.at);
  }
  assert.match(CSS['tokens.css'], /--font-display: var\(--font-sans\);/);
  assert.doesNotMatch(CSS['tokens.css'], /serif"|ui-serif|Georgia/);
});

test('type: B612 leaves its parentheses to the next face, and the subset covers the rest', () => {
  const faces = CSS['base.css'].split('@font-face').slice(1).map((f) => f.slice(0, f.indexOf('}')));
  const b612 = faces.filter((f) => /font-family: "B612";/.test(f));
  assert.equal(b612.length, 2);
  for (const f of b612) {
    const ranges = /unicode-range: ([^;]+);/.exec(f)[1].split(',').map((r) => r.trim().slice(2).split('-').map((x) => parseInt(x, 16)));
    const has = (c) => ranges.some(([a, b = a]) => c >= a && c <= b);
    for (const c of '()') assert.ok(!has(c.codePointAt(0)), 'they read as square brackets at text sizes');
    for (const c of 'Az09 \'*[]é–’…→≤') assert.ok(has(c.codePointAt(0)), c);
  }
  assert.ok(faces.some((f) => /"B612 fallback"/.test(f) && /U\+0020-024F/.test(f)), 'the scaled fallback has them');
});

test('the evidence label’s background means "someone outside wrote this" and nothing else', () => {
  const uses = decls.filter((d) => /--color-evidence-bg/.test(d.value) && !d.prop.startsWith('--')).map((d) => d.rule.selector);
  assert.ok(uses.length >= 1);
  for (const s of uses) assert.match(s, /^\.(evidence|code|peek)$/, s);
});

test('resting areas are set apart by tone: no outline, no shadow, no gradient', () => {
  const AREAS = ['.panel', '.area', '.listdetail__list', '.pane', '.digest', '.truth', '.decoy', '.ccard', '.parea', '.pcheck', '.psummary', '.ws-sum', '.reveal', '.shell__top'];
  for (const r of ALL) {
    if (print(r) || !splitTop(r.selector).some((s) => AREAS.includes(s))) continue;
    for (const d of r.decls) {
      if (/^border$|^border-(top|right|bottom|left)$/.test(d.prop)) assert.fail(`${r.selector}: ${d.prop}: ${d.value}`);
      if (d.prop === 'box-shadow') assert.equal(d.value, 'none', r.selector);
      if (d.prop.startsWith('background')) assert.doesNotMatch(d.value, /gradient/, r.selector);
    }
  }
  // Shadows only on what floats.
  const FLOATS = /menu|dialog|drawer|palette|toast|peek|tour|field__card|live-pill|tabbar/;
  for (const d of decls.filter((x) => x.prop === 'box-shadow' && x.value !== 'none')) assert.match(d.rule.selector, FLOATS, `${d.at}: ${d.value}`);
});

test('no rule needs !important except print, hidden and reduced motion', () => {
  for (const d of decls) {
    if (!/!important/.test(d.value) || print(d.rule) || d.rule.file === 'base.css') continue;
    assert.match(d.at, /field__name/, `${d.at}: ${d.prop}`);
  }
});
