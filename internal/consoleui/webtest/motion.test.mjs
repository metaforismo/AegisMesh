// The motion system, checked from the stylesheets themselves
// (docs/design-system.md, "Motion"). Each test names the rule it keeps:
// reduced motion is one switch shared by the OS setting and the in-app
// preference; nothing travels, scales or loops without a token that the
// switch neutralises; hover lives only on fine pointers; every pressable
// thing answers on :active; curves and durations come from the tokens.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { rules, splitTop, stripComments } from './cssrules.mjs';

const read = (name) => readFileSync(new URL(`../static/assets/css/${name}`, import.meta.url), 'utf8');
const FILES = ['tokens.css', 'base.css', 'components.css', 'app.css'];
const SOURCES = Object.fromEntries(FILES.map((f) => [f, read(f)]));
const ALL = FILES.flatMap((f) => rules(SOURCES[f]).map((r) => ({ ...r, file: f })));

const REDUCED_MEDIA = '@media (prefers-reduced-motion: reduce)';
const FINE_HOVER = '@media (hover: hover) and (pointer: fine)';
const TRAVEL = new Set(['transform', 'translate', 'scale', 'rotate', 'clip-path', 'offset-distance']);

const declMap = (rs) => Object.fromEntries(rs.flatMap((r) => r.decls.map((d) => [`${r.selector.replace(/\[data-reduce-motion\]\s*/g, '').replace(/^:root\s*$/, ':root')}|${d.prop}`, d.value])));

test('the OS reduced-motion setting and "Always reduce" set identical tokens', () => {
  const tokens = rules(SOURCES['tokens.css']);
  const media = tokens.filter((r) => r.context.includes(REDUCED_MEDIA));
  const attr = tokens.filter((r) => r.selector === ':root[data-reduce-motion]' && r.context.length === 0);
  assert.ok(media.length && attr.length, 'both reduced blocks exist in tokens.css');
  const a = Object.fromEntries(media.flatMap((r) => r.decls.map((d) => [d.prop, d.value])));
  const b = Object.fromEntries(attr.flatMap((r) => r.decls.map((d) => [d.prop, d.value])));
  assert.deepEqual(b, a);
});

test('every travel token is neutral under reduced motion', () => {
  const root = rules(SOURCES['tokens.css']).find((r) => r.selector === ':root' && r.context.length === 0);
  const reduced = Object.fromEntries(rules(SOURCES['tokens.css']).filter((r) => r.selector === ':root[data-reduce-motion]').flatMap((r) => r.decls.map((d) => [d.prop, d.value])));
  const travel = root.decls.filter((d) => /^--(motion|press)-/.test(d.prop));
  assert.ok(travel.length >= 8, 'travel tokens are defined');
  for (const { prop } of travel) {
    assert.ok(prop in reduced, `${prop} has a reduced value`);
    assert.match(reduced[prop], /^(0(px|%)?|1)$/, `${prop} is neutral (0, 0px, 0% or 1) when reduced, got ${reduced[prop]}`);
  }
  // Durations shorten but colour and opacity still ease; the chart entry
  // (a scale) and staggers go entirely.
  assert.equal(reduced['--duration-chart'], '0ms');
  assert.equal(reduced['--stagger'], '0ms');
});

test('base.css applies the same reduced rules for the media query and the attribute', () => {
  const base = rules(SOURCES['base.css']);
  const media = base.filter((r) => r.context.includes(REDUCED_MEDIA));
  const attr = base.filter((r) => r.context.length === 0 && r.selector.includes('[data-reduce-motion]'));
  assert.ok(media.length >= 2 && attr.length === media.length, 'one attribute rule per media rule');
  assert.deepEqual(declMap(attr), declMap(media));
});

test('under reduced motion only colour and opacity transition: nothing travels', () => {
  const base = rules(SOURCES['base.css']).filter((r) => r.selector.includes('[data-reduce-motion] *') || (r.context.includes(REDUCED_MEDIA) && r.selector.startsWith('*')));
  assert.equal(base.length, 2);
  for (const r of base) {
    const list = r.decls.find((d) => d.prop === 'transition-property');
    assert.ok(list, 'the reduced block narrows transition-property');
    const props = splitTop(list.value.replace(/!important/, '')).map((p) => p.trim());
    for (const p of props) assert.ok(!TRAVEL.has(p) && p !== 'all', `${p} must not transition under reduced motion`);
    assert.ok(props.includes('opacity'), 'opacity keeps easing');
    for (const prop of ['transition-delay', 'animation-delay']) assert.match(r.decls.find((d) => d.prop === prop)?.value || '', /^0s !important$/, `${prop} is dropped`);
  }
});

// Animations reached by name from shorthands and animation-name.
function animationUses(name) {
  return ALL.flatMap((r) => r.decls
    .filter((d) => (d.prop === 'animation' || d.prop === 'animation-name') && new RegExp(`(^|[\\s,])${name}([\\s,]|$)`).test(d.value))
    .map((d) => ({ ...d, selector: r.selector, file: r.file, rule: r })));
}

test('every keyframe that travels does so through a token the reduced switch neutralises', () => {
  const frames = ALL.filter((r) => r.context.some((c) => c.startsWith('@keyframes ')));
  const names = [...new Set(frames.map((r) => r.context.find((c) => c.startsWith('@keyframes ')).slice(11)))];
  assert.ok(names.length >= 6, 'keyframes were found');
  for (const name of names) {
    const decls = frames.filter((r) => r.context.includes(`@keyframes ${name}`)).flatMap((r) => r.decls);
    const travel = decls.filter((d) => TRAVEL.has(d.prop) && d.value !== 'none' && !/^inset\(0( 0)*\)$/.test(d.value));
    if (!travel.length) continue; // opacity / colour only: allowed under reduced motion
    // Rotation in place is progress, not travel (the spinner).
    if (name === 'spin') continue;
    const tokened = travel.every((d) => /var\(--motion-/.test(d.value) || d.value === 'scale(1)');
    if (tokened) continue;
    // Otherwise it must be an ambient loop that the reduced switch stops.
    const uses = animationUses(name);
    assert.ok(uses.length, `@keyframes ${name} is used`);
    for (const u of uses) {
      const count = u.prop === 'animation' ? u.value : u.rule.decls.find((d) => d.prop === 'animation-iteration-count')?.value || '';
      assert.match(count, /var\(--motion-loop\)/, `@keyframes ${name} (${u.file} ${u.selector}) travels without a --motion-* token or a --motion-loop count`);
    }
  }
});

test('nothing loops forever except the spinner; ambient loops use --motion-loop', () => {
  for (const r of ALL) {
    for (const d of r.decls) {
      if (!/^animation(-iteration-count)?$/.test(d.prop) || !/\binfinite\b/.test(d.value)) continue;
      assert.match(d.value, /^spin\b/, `${r.file} ${r.selector}: "${d.value}" loops forever; use var(--motion-loop)`);
    }
  }
});

const TIMING_PROPS = /^(transition|transition-timing-function|animation|animation-timing-function)$/;
test('curves are tokens: no CSS keyword easings, no inline cubic-bezier, never ease-in', () => {
  for (const r of ALL) {
    for (const d of r.decls) {
      if (!TIMING_PROPS.test(d.prop)) continue;
      const v = d.value.replace(/var\([^)]*\)/g, '');
      assert.doesNotMatch(v, /\b(ease|ease-in|ease-out|ease-in-out|linear|step-start|step-end)\b(?!-)/, `${r.file} ${r.selector}: ${d.prop}: ${d.value} uses a keyword curve; use --ease-*`);
      assert.doesNotMatch(v, /cubic-bezier\(/, `${r.file} ${r.selector}: inline cubic-bezier; add a token`);
    }
  }
  assert.doesNotMatch(stripComments(SOURCES['tokens.css']), /--ease-[a-z-]+:\s*ease-in\b(?!-)/, 'no ease-in token');
});

// The only literal times allowed in a transition or animation: zero, and
// the periods of the slow ambient loops, the spinner and the indeterminate
// route progress, which are not UI feedback.
const LITERAL_TIMES = new Set(['0s', '0ms', '0.7s', '2.4s']);
test('durations are tokens; transitions name their properties (never all)', () => {
  for (const r of ALL) {
    for (const d of r.decls) {
      if (!/^(transition|animation)(-duration|-delay)?$/.test(d.prop)) continue;
      const v = d.value.replace(/var\([^)]*\)/g, '').replace(/calc\([^)]*\)/g, '');
      for (const t of v.match(/\b\d*\.?\d+m?s\b/g) || []) assert.ok(LITERAL_TIMES.has(t), `${r.file} ${r.selector}: ${d.prop}: literal ${t}; use a --duration-* token`);
      if (d.prop === 'transition') assert.doesNotMatch(d.value, /(^|,\s*)all\b/, `${r.file} ${r.selector}: transition: all`);
    }
  }
});

test('focus rings and layout never animate', () => {
  const LAYOUT = /^(width|height|top|left|right|bottom|margin|padding|inset|outline|outline-offset|outline-width|border-width|font-size)/;
  for (const r of ALL) {
    for (const d of r.decls) {
      if (d.prop === 'transition') {
        for (const part of splitTop(d.value)) assert.doesNotMatch(part.split(/\s+/)[0], LAYOUT, `${r.file} ${r.selector}: transitions ${part}`);
      }
      if (d.prop === 'transition-property') {
        for (const p of splitTop(d.value.replace(/!important/, ''))) assert.doesNotMatch(p, LAYOUT, `${r.file} ${r.selector}: transitions ${p}`);
      }
    }
  }
  const frames = ALL.filter((r) => r.context.some((c) => c.startsWith('@keyframes ')));
  for (const r of frames) for (const d of r.decls) assert.doesNotMatch(d.prop, LAYOUT, `${r.context.at(-1)} animates ${d.prop}`);
});

test('will-change is not used (nothing measured needs it)', () => {
  for (const r of ALL) for (const d of r.decls) assert.notEqual(d.prop, 'will-change', `${r.file} ${r.selector}`);
});

test('hover styles apply only to fine pointers that can hover', () => {
  const offenders = ALL
    .filter((r) => /:hover\b/.test(r.selector) && !r.context.includes(FINE_HOVER))
    .map((r) => `${r.file}: ${r.selector}`);
  assert.deepEqual(offenders, [], 'wrap these in @media (hover: hover) and (pointer: fine)');
  for (const f of FILES) assert.doesNotMatch(stripComments(SOURCES[f]), /@media \(hover: hover\) \{/, `${f}: a hover query without (pointer: fine)`);
});

// Everything the operator presses answers on pointer-down.
const PRESSABLE = [
  '.btn', '.copy', '.segmented button', '.th-sort', '.fchip__remove', '.help-tip', '.cell-filter',
  '.choice', '.fw-link', '.rule-link', '.source-chip', '.token-link', '.menu__item', '.palette__item', '.notify-item',
  '.area-link', '.nav-link', '.tabbar__link', '.look', '.change-row', '.vrow__link', '.story__event',
  'a.tcell', 'button.flow__step', 'label.perm__row', '.table tbody tr:has([data-row-link])',
  '.settings-nav__link', '.guide__toc a', '.ccard:has([data-row-link])', '.rrow__sum',
];
test('every pressable thing has an :active state', () => {
  const selectors = ALL.flatMap((r) => splitTop(r.selector));
  for (const p of PRESSABLE) {
    assert.ok(selectors.some((s) => s.startsWith(`${p}:active`)), `${p} has no :active rule`);
  }
  // Pressed states are not held back by a transition.
  const rows = ALL.filter((r) => r.selector.includes(':active') && r.decls.some((d) => d.prop === 'background'));
  for (const r of rows) assert.equal(r.decls.find((d) => d.prop === 'transition-duration')?.value, '0ms', `${r.selector} shows its pressed tone at once`);
  // Scales are tokens, so reduced motion turns them off.
  for (const r of ALL.filter((x) => x.selector.includes(':active'))) {
    for (const d of r.decls.filter((x) => x.prop === 'transform')) assert.match(d.value, /var\(--press-scale(-sm)?\)/, `${r.selector}: ${d.value}`);
  }
});

test('popovers grow from their trigger and leave faster than they enter', () => {
  const menu = ALL.find((r) => r.selector === '.menu' && r.file === 'components.css');
  const open = ALL.find((r) => r.selector === '.menu:popover-open' && !r.context.length);
  const start = ALL.find((r) => r.selector === '.menu:popover-open' && r.context.includes('@starting-style'));
  assert.ok(menu && open && start);
  const get = (r, p) => r.decls.find((d) => d.prop === p)?.value;
  assert.match(get(menu, 'transform'), /scale\(var\(--motion-scale-in\)\)/);
  assert.ok(get(menu, 'transform-origin'), 'a default origin at the trigger side');
  assert.match(get(menu, 'transition'), /var\(--duration-instant\)/, 'exit is the short duration');
  assert.equal(get(open, 'transition-duration'), 'var(--duration-fast)', 'entry is longer than exit');
  assert.match(get(menu, 'transition'), /display var\(--duration-instant\) allow-discrete/, 'interruptible: display is discrete');
  // The command palette is a keyboard surface: it never animates.
  const palette = ALL.filter((r) => /^\.palette(\[open\])?$/.test(r.selector));
  for (const r of palette) assert.ok(!r.decls.some((d) => d.prop === 'transition' || d.prop === 'animation'), `${r.selector} must not animate`);
});

test('a route transition never holds input', () => {
  assert.ok(ALL.some((r) => r.selector === '::view-transition' && r.decls.some((d) => d.prop === 'pointer-events' && d.value === 'none')));
});

// ---- lib/motion.js and the in-app switch ---------------------------------

import { skeletonHold, SKELETON_MIN_MS, popoverOrigin, flipOffsets } from '../static/assets/js/lib/motion.js';

test('a skeleton that just appeared is held, one that has been up is not', () => {
  assert.equal(skeletonHold(1000, 1000), SKELETON_MIN_MS);
  assert.equal(skeletonHold(1000, 1150), 50);
  assert.equal(skeletonHold(1000, 1400), 0);
  assert.equal(skeletonHold(NaN, 1000), 0, 'no skeleton, no hold');
  assert.ok(SKELETON_MIN_MS <= 250, 'never a perceptible wait');
});

test('popovers take their transform-origin from the trigger', () => {
  // A right-pinned menu whose right edge is at 1000px, under a bell centred at 980px.
  assert.equal(popoverOrigin({ anchor: 'right', edge: 1000, center: 980 }), 'calc(100% - 20px) 0');
  // A tip pinned left at 8px (clamped by the viewport) under a button centred at 40px.
  assert.equal(popoverOrigin({ anchor: 'left', edge: 8, center: 40, width: 320 }), '32px 0');
  // The origin stays inside the box.
  assert.equal(popoverOrigin({ anchor: 'left', edge: 8, center: 900, width: 320 }), '320px 0');
  assert.equal(popoverOrigin({ anchor: 'right', edge: 500, center: 520 }), 'calc(100% - 0px) 0');
  // Unknown geometry falls back to the anchored corner, never the centre.
  assert.equal(popoverOrigin({ anchor: 'left' }), 'top left');
  assert.equal(popoverOrigin({}), 'top right');
});

test('FLIP offsets only for items that moved and are still there', () => {
  const a = {}; const b = {}; const c = {};
  const before = new Map([[a, 100], [b, 160], [c, 220]]);
  const after = new Map([[a, 160], [b, 160]]);
  const out = flipOffsets(before, after);
  assert.deepEqual([...out.entries()], [[a, -60]]);
});

test('"Always reduce" in Preferences switches the same attribute the CSS reads', async () => {
  const attrs = new Set();
  const root = {
    dataset: {},
    style: {},
    toggleAttribute: (k, on) => (on ? attrs.add(k) : attrs.delete(k)),
    hasAttribute: (k) => attrs.has(k),
    setAttribute: (k) => attrs.add(k),
    removeAttribute: (k) => attrs.delete(k),
  };
  const saved = { document: globalThis.document, matchMedia: globalThis.matchMedia };
  globalThis.document = { documentElement: root, querySelector: () => null, querySelectorAll: () => [] };
  globalThis.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
  try {
    const { applyPreferences, prefersReducedMotion } = await import('../static/assets/js/ui/shell.js');
    applyPreferences({ reduce_motion: 'on' });
    assert.ok(attrs.has('data-reduce-motion'));
    assert.equal(prefersReducedMotion(), true);
    applyPreferences({ reduce_motion: 'system' });
    assert.ok(!attrs.has('data-reduce-motion'));
    assert.equal(prefersReducedMotion(), false);
    // Following the system: the OS setting alone also counts.
    globalThis.matchMedia = (q) => ({ matches: q === '(prefers-reduced-motion: reduce)' });
    assert.equal(prefersReducedMotion(), true);
  } finally {
    globalThis.document = saved.document;
    globalThis.matchMedia = saved.matchMedia;
  }
  // And the CSS reads that attribute in the very blocks the OS query uses
  // (the identical-blocks tests above).
  assert.match(SOURCES['tokens.css'], /:root\[data-reduce-motion\] \{/);
});
