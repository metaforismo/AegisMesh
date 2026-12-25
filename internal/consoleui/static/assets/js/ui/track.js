// Draws lib/track.js: the glyph, the field, a session's track and a
// campaign's route. Geometry and grammar live there; this file only turns it
// into SVG and wires the pointer and the keyboard.
//
// Rules: text an attacker controls (sources, summaries, step shapes) is HTML
// evidence laid over the drawing, never SVG text; one tab stop per drawing
// with arrow keys inside it; every drawing has a table that says the same.

import { h, svg, mount } from '../lib/dom.js';
import { href, isSessionId, isEventId } from '../lib/route.js';
import { CLASSIFICATIONS, classificationMeta, surfacesOf } from '../lib/taxonomy.js';
import { formatClock, formatCount, formatDateTime, formatMoment, formatDurationMs, formatRelative, zoneLabel, timeZone, truncate } from '../lib/format.js';
import {
  trackDash, railPath, markPath, seedOf, glyphLayout, fieldLanes, fieldRange, fieldLayout, trackOrder, laneRipples, volumeLayout, timeTicks,
  sessionLayout, roundedPath, campaignLayout, trackWeight, trackTone, trackTexture, visitParts, fieldTally, strokeOf, scanFloor,
} from '../lib/track.js';
import { bucketRange } from '../lib/chart.js';
import { clientShort } from '../lib/insight.js';
import { readingOf, surfaceName, visitFacts, visitLabel, tallyText } from '../lib/visit.js';
import { evidence, sourceName, scopeChip, glyph, sevChip, table, timeEl, anchorPopover } from './components.js';
import { icon } from './icons.js';
import { scopeMeta } from '../lib/address.js';

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const pad = (n) => String(n).padStart(2, '0');
const isoOf = (t) => new Date(t).toISOString();
const px = (n) => `${Math.round(n * 10) / 10}px`;
const at = (el, { x, y, w, h: hh }) => {
  if (x !== undefined) el.style.left = px(x);
  if (y !== undefined) el.style.top = px(y);
  if (w !== undefined) el.style.width = px(w);
  if (hh !== undefined) el.style.height = px(hh);
  return el;
};

// A tick reads as a clock time, and as a date where the day changes.
function tickLabel({ t, step }) {
  const d = new Date(t);
  const local = timeZone() === 'local';
  const [hh, mm, da, mo] = local ? [d.getHours(), d.getMinutes(), d.getDate(), d.getMonth()] : [d.getUTCHours(), d.getUTCMinutes(), d.getUTCDate(), d.getUTCMonth()];
  return step >= 86400e3 || (hh === 0 && mm === 0) ? `${MONTHS[mo]} ${da}` : `${pad(hh)}:${pad(mm)}`;
}
const zoneOffset = (t) => (timeZone() === 'local' ? -new Date(t).getTimezoneOffset() * 60e3 : 0);


function mark(cls, x, y, r, className = '') {
  return svg('path', { class: ['tmark', `tmark--${CLASSIFICATIONS.includes(cls) ? cls : 'interaction'}`, className], d: markPath(cls, x, y, r) });
}

// A visit in a lane of the field: an upright stroke centred on (x, y).
function strokeAt(x, y, tone, scale = 1) {
  const [w, hh] = strokeOf(tone, scale);
  return svg('path', { class: ['tstroke', `tstroke--${tone}`], d: `M${x - w / 2} ${y - hh / 2}h${w}v${hh}h${-w}z` });
}

function line(d, { tone, texture, weight, className = '' }) {
  const el = svg('path', { class: ['tline', `tline--${tone}`, className], d });
  el.style.strokeWidth = String(weight);
  const dash = trackDash(texture, weight);
  if (dash) el.style.strokeDasharray = dash;
  return el;
}

// Measure once mounted, then again whenever the width changes. Screens are
// built detached, so the first drawing uses the width the page will have.
function responsive(el, draw, guess) {
  let width = 0;
  const run = (w) => {
    const next = Math.floor(w);
    if (next < 40 || Math.abs(next - width) < 2) return;
    width = next;
    draw(width);
  };
  run(guess());
  if (typeof ResizeObserver === 'function') new ResizeObserver((entries) => run(entries[0].contentRect.width)).observe(el);
}
const pageWidth = () => {
  const vw = globalThis.innerWidth || 1200;
  return Math.min(vw, 1760) - (vw < 720 ? 32 : 48);
};

// ---- Glyph -------------------------------------------------------------------------

// A visit in a table row, a notification or a case. Decorative: the row
// carries the words.
export function trackGlyph(s, { width = 72, height = 20 } = {}) {
  const g = glyphLayout(s, { width, height });
  const opts = { tone: g.tone, texture: g.texture, weight: g.weight };
  const upright = (x) => line(`M${x} ${g.ys[0]}V${g.ys[g.ys.length - 1]}`, { ...opts, weight: 1, texture: 'plain', className: 'tline--stem' });
  return svg('svg', { class: 'tglyph', viewBox: `0 0 ${width} ${height}`, 'aria-hidden': 'true', focusable: 'false' },
    g.lanes.map((l) => svg('line', { class: 'tglyph__lane', x1: 0, x2: width, y1: l.y, y2: l.y })),
    g.ys.length > 1 ? upright(g.x1) : null,
    g.ys.length > 1 && g.mark ? upright(g.x2) : null,
    g.ys.map((y) => line(railPath(g.x1, g.x2, y, { texture: g.texture, seed: seedOf(s?.id), amp: 1 }), opts)),
    g.mark ? mark(g.mark.cls, g.mark.x, g.mark.y, 3) : null);
}

// Opening a visit from a row or from the field keeps it in sight: the
// clicked glyph shares a view-transition name with the drawing on the story
// page. Skipped by the browser when transitions are off.
export function carryGlyph(root) {
  root.addEventListener('click', (e) => {
    const a = e.target.closest?.('a[href^="#/sessions/"]');
    if (!a || e.metaKey || e.ctrlKey || e.shiftKey) return;
    const g = a.querySelector('.tglyph') || a.closest('[data-visit-row]')?.querySelector('.tglyph') || root.querySelector('.field__card.is-shown .tglyph');
    if (!g) return;
    g.style.viewTransitionName = 'visit';
    setTimeout(() => { g.style.viewTransitionName = ''; }, 1500);
  }, true);
}

// ---- How to read it --------------------------------------------------------------------

// The field draws visits; the story and a campaign draw steps. Each has its
// own key, because a mark means a whole visit in one and an event in the other.
let keySeq = 0;
export function trackKey(scale = 'steps') {
  const id = `track-key-${++keySeq}`;
  const sample = (texture, weight, tone) => svg('svg', { class: 'tkey__line', viewBox: '0 0 44 12', 'aria-hidden': 'true', focusable: 'false' }, line(railPath(2, 42, 6, { texture, seed: 41 }), { texture, weight, tone }));
  const stroke = (severity) => svg('svg', { class: 'tkey__stroke', viewBox: '0 0 12 18', 'aria-hidden': 'true', focusable: 'false' }, strokeAt(6, 9, trackTone(severity)));
  const row = (sampleEl, text) => h('li', null, h('span', { class: 'tkey__sample' }, sampleEl), h('span', null, text));
  const head = (text) => h('p', { class: 'tkey__head' }, text);
  const readings = h('ul', { class: 'tkey__list' },
    row(sample('plain', 1.5, 'quiet'), 'No clear reading'),
    row(sample('auto', 1.5, 'quiet'), 'Reads as automated'),
    row(sample('agent', 1.5, 'quiet'), 'Reads as a possible AI agent'),
    row(sample('person', 1.5, 'quiet'), 'Reads as a person'));
  const body = scale === 'field' ? [
    h('p', { class: 'tkey__lead' }, 'Each visit is a stroke on every decoy it touched. When many come at once the strokes stack up. Point at one to see the upright that joins its decoys; named visits always show theirs.'),
    head('How tall and heavy: the highest severity'),
    h('ul', { class: 'tkey__list tkey__list--pairs' },
      row(stroke('critical'), 'Critical'),
      row(stroke('high'), 'High'),
      row(stroke('medium'), 'Medium'),
      row(stroke(''), 'Low, info or none')),
    head('The tail, when a visit lasted long enough: how it reads'),
    readings,
    head('Around the visits'),
    h('ul', { class: 'tkey__list' },
      row(glyph('canary_invocation'), 'Called a decoy tool at some point'),
      row(h('span', { class: 'tkey__band' }), 'Every event the decoy recorded, drawn visits or not')),
  ] : [
    h('p', { class: 'tkey__lead' }, 'Each mark is one recorded step, on the decoy it reached, from left to right in time. The line joins the steps of one visit.'),
    head('What the line looks like: how the visit reads'),
    readings,
    head('How heavy it is: the highest severity'),
    h('ul', { class: 'tkey__list' },
      row(sample('plain', trackWeight(''), 'quiet'), 'None, info or low'),
      row(sample('plain', trackWeight('medium'), 'medium'), 'Medium'),
      row(sample('plain', trackWeight('high'), 'high'), 'High'),
      row(sample('plain', trackWeight('critical'), 'critical'), 'Critical')),
    head('The marks'),
    h('ul', { class: 'tkey__list' },
      row(glyph('interaction'), 'Used a decoy'),
      row(glyph('canary_invocation'), 'Called a decoy tool'),
      row(glyph('correlation_signal'), 'A rule linked several steps; not a step itself')),
  ];
  const btn = h('button', { class: ['btn', 'btn--quiet', 'btn--sm'], type: 'button', popovertarget: id }, icon('help', { size: 'sm' }), 'How to read this');
  const pop = h('div', { class: ['menu', 'tkey'], id, popover: 'auto', tabindex: '-1', 'aria-label': 'How to read the drawing' }, body,
    h('p', { class: 'tkey__note' }, 'A reading describes pace and rules. It is not a verdict about who is behind a visit. ', h('a', { href: '#/guide?t=automation' }, 'More in the guide')));
  anchorPopover(pop, btn, { align: 'right' });
  return [btn, pop];
}

// ---- The field ---------------------------------------------------------------------------

// How near a visit the pointer must be to pick it.
const REACH_PX = 14;
const LABEL_CHARS = 22;
const labelWidth = (s) => Math.min(LABEL_CHARS, Array.from(String(s?.source ?? '')).length) * 7.3 + 12 + (scopeMeta(s?.source) ? scopeMeta(s.source).label.length * 6.6 + 18 : 0);

function visitCard(s) {
  const r = readingOf(s);
  return [
    h('div', { class: 'field__card-top' }, trackGlyph(s, { width: 96, height: 26 }), sevChip(s.max_severity)),
    h('p', { class: 'field__card-src' }, sourceName(s.source, { max: 40 })),
    h('p', null, visitFacts(s)),
    h('p', { class: 'field__card-meta' }, `${r.phrase}. Last seen ${formatRelative(s.last_seen)}.`)];
}

// `lanes`: the overview's by_sensor. `buckets`: the overview's buckets.
// `more`: the server holds visits that were not listed. onRange({ since,
// until }) opens the events of one bucket. `limit`: how many visits the
// caller will list at most once every page is in. `scanned`: how many of the
// newest events the visits were rebuilt from, when that was not all of them. `tools`: extra controls for the
// row above the drawing.
export function fieldView({ sessions, total, limit = Infinity, scanned = 0, lanes: bySensor, buckets, start, end, loading = false, scanLimited = false, onRange, tools = null }) {
  const listed = [...sessions];
  let grandTotal = Number(total) || listed.length;
  const narrow = () => (globalThis.innerWidth || 1200) < 720;
  const openRange = () => fieldRange(listed, start, end, { coming: Math.min(grandTotal, limit), floor: scanFloor(buckets, scanned, start) });
  let range = openRange();
  let layout = null;
  let drawn = false;
  let asTable = false;

  const base = svg('svg', { class: 'field__base', 'aria-hidden': 'true', focusable: 'false' });
  const tracks = svg('svg', { class: 'field__tracks', role: 'group', 'aria-label': 'Visits. Arrow keys move between visits in time order; Enter opens one.', focusable: 'false' });
  const names = h('div', { class: 'field__names' });
  const tags = h('div', { class: 'field__tags', 'aria-hidden': 'true' });
  const card = h('div', { class: 'field__card', 'aria-hidden': 'true' });
  const plot = h('div', { class: 'field__plot' }, base, tracks, names, tags, card);
  const note = h('p', { class: 'field__note' });
  const whole = h('button', { class: ['btn', 'btn--quiet', 'btn--sm'], type: 'button', hidden: true });
  const tableBtn = h('button', { class: ['btn', 'btn--quiet', 'btn--sm'], type: 'button', 'aria-pressed': 'false' }, icon('rows-dense', { size: 'sm' }), 'Table');
  const tableSlot = h('div', { class: 'field__table', hidden: true });
  const el = h('section', { class: 'fieldmap', 'aria-label': 'The field: visits across your decoys over time' },
    h('div', { class: 'field__bar' }, note, h('div', { class: 'field__tools' }, whole, trackKey('field'), tableBtn, tools)),
    plot, tableSlot);

  // ---- Notes beside the numbers ----
  const paintNote = () => {
    const shown = layout ? layout.tracks.length : 0;
    if (!listed.length) {
      note.textContent = loading ? 'Reading visits…' : 'No visits to draw in this window.';
      return;
    }
    const inView = layout ? layout.considered - layout.outside : 0;
    const known = Math.min(...listed.map((s) => Date.parse(s.first_seen)).filter(Number.isFinite));
    const parts = [range.zoomed && whole.dataset.by === 'hand'
      ? `${formatCount(shown)} of ${formatCount(inView)} visits in these hours drawn.`
      : tallyText(fieldTally(layout, listed), { total: grandTotal })];
    if (scanLimited && known > start + (end - start) * 0.02) parts.push(`Before ${formatMoment(isoOf(known))} only counts are known, not visits.`);
    note.textContent = parts.join(' ');
  };

  // ---- Card ----
  const showCard = (t) => {
    mount(card, visitCard(t.session));
    card.classList.add('is-shown');
    const w = card.offsetWidth || 260;
    const hh = card.offsetHeight || 120;
    const box = plot.clientWidth || layout.plot.x + layout.plot.w;
    const y0 = Math.min(...t.rails.map((r) => r.y));
    const y1 = Math.max(...t.rails.map((r) => r.y));
    const below = y1 + 14;
    const rect = plot.getBoundingClientRect?.();
    const roomBelow = rect ? (globalThis.innerHeight || 900) - rect.top - below : 999;
    at(card, { x: Math.max(0, Math.min(t.x2 - w / 2, box - w)), y: roomBelow > hh + 12 ? below : y0 - hh - 14 });
  };
  const hideCard = () => card.classList.remove('is-shown');

  const anchors = [];
  let hotIndex = -1;
  const setHot = (i) => {
    if (i === hotIndex) return;
    anchors[hotIndex]?.classList.remove('is-hot');
    hotIndex = i;
    tracks.classList.toggle('is-active', i >= 0);
    tags.classList.toggle('is-dim', i >= 0);
    if (i < 0) { hideCard(); return; }
    anchors[i].classList.add('is-hot');
    showCard(layout.tracks[i]);
  };
  const grab = svg('a', { class: 'field__grab', tabindex: '-1', 'aria-hidden': 'true' });
  const nearest = (e) => {
    const r = tracks.getBoundingClientRect();
    const mx = (e.clientX - r.left) * ((lastWidth || r.width) / (r.width || 1));
    const my = (e.clientY - r.top) * ((lastWidth || r.width) / (r.width || 1));
    let best = -1;
    let cost = REACH_PX;
    layout?.tracks.forEach((t, i) => t.rails.forEach((q) => {
      const d = Math.hypot(Math.max(t.x1 - mx, 0, mx - t.x2), Math.max(0, Math.abs(my - q.y) - (mx > t.x1 + 4 ? 0 : q.h / 2)));
      if (d < cost) { cost = d; best = i; }
    }));
    return { i: best, mx, my };
  };
  const follow = (e) => {
    const { i, mx, my } = nearest(e);
    const id = layout?.tracks[i]?.session.id;
    if (isSessionId(id)) grab.setAttribute('href', href('sessions', id)); else grab.removeAttribute('href');
    const c = grab.firstChild;
    c?.setAttribute('cx', i < 0 ? -99 : mx);
    c?.setAttribute('cy', i < 0 ? -99 : my);
    setHot(i);
  };
  // While the volume strip is under the pointer it has the card to itself.
  const onStrip = (e) => Boolean(e.target.closest?.('.vol'));
  tracks.addEventListener('pointermove', (e) => { if (onStrip(e)) { if (hotIndex >= 0) setHot(-1); } else follow(e); });
  tracks.addEventListener('pointerleave', () => setHot(-1));
  // A tap shows the visit; a second tap opens it.
  tracks.addEventListener('click', (e) => { if (!onStrip(e) && !e.target.closest?.('a')) follow(e); });

  const paintTracks = (list, offset) => {
    list.forEach((t, k) => {
      const i = offset + k;
      const s = t.session;
      const opts = { tone: t.tone, texture: t.texture, weight: t.weight };
      const body = [
        t.rails.map((r) => svg('path', { class: 'thit', d: `M${t.x1} ${r.y - r.h / 2}V${r.y + r.h / 2}M${t.x1} ${r.y}H${t.x2}` })),
        line(`M${t.x1} ${t.upright.y1}V${t.upright.y2}`, { ...opts, weight: 1, texture: 'plain', className: 'tline--upright' }),
        t.long ? t.rails.map((r) => line(railPath(t.x1, t.x2, r.y, { texture: t.texture, seed: seedOf(s.id) }), opts)) : null,
        t.rails.map((r) => strokeAt(t.x1, r.y, t.tone, layout.scale)),
        t.mark ? mark(t.mark.cls, t.mark.x, t.mark.y, 3.25) : null,
      ];
      const cls = ['ttrack', t.label ? 'is-named' : ''];
      const a = isSessionId(s.id)
        ? svg('a', { class: cls, href: href('sessions', s.id), tabindex: '-1', 'aria-label': visitLabel(s, { from: formatDateTime(s.first_seen), to: formatDateTime(s.last_seen) }) }, body)
        : svg('g', { class: cls }, body);
      a.addEventListener('focus', () => setHot(i));
      a.addEventListener('blur', () => setHot(-1));
      a.addEventListener('keydown', (e) => step(e, i));
      anchors[i] = a;
      tracks.appendChild(a);
      if (t.label) tags.appendChild(at(h('span', { class: ['field__tag', `field__tag--${t.tone}`] }, evidence(truncate(s.source, LABEL_CHARS)), scopeChip(scopeMeta(s.source))), { x: t.label.x, y: t.label.y }));
    });
    tracks.appendChild(grab);
    const order = trackOrder(layout.tracks);
    anchors.forEach((a, i) => a?.setAttribute('tabindex', i === order[order.length - 1] ? '0' : '-1'));
  };
  function step(e, i) {
    const order = trackOrder(layout.tracks);
    const p = order.indexOf(i);
    const mine = layout.tracks[i];
    let next = -1;
    if (e.key === 'ArrowRight') next = order[Math.min(order.length - 1, p + 1)];
    else if (e.key === 'ArrowLeft') next = order[Math.max(0, p - 1)];
    else if (e.key === 'Home') next = order[0];
    else if (e.key === 'End') next = order[order.length - 1];
    else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      const dir = e.key === 'ArrowDown' ? 1 : -1;
      const y = mine.rails[0].y;
      let best = Infinity;
      layout.tracks.forEach((t, k) => {
        const dy = (t.rails[0].y - y) * dir;
        if (k === i || dy < 2) return;
        const cost = dy + Math.abs(t.x2 - mine.x2) * 0.35;
        if (cost < best) { best = cost; next = k; }
      });
    } else if (e.key === 'Escape') { anchors[i].blur(); return; }
    if (next < 0) return;
    e.preventDefault();
    anchors.forEach((a, k) => a?.setAttribute('tabindex', k === next ? '0' : '-1'));
    anchors[next]?.focus();
  }

  // ---- Volume strip: exact counts for the whole window; drag it to choose
  // what the lanes show ----
  const volumeOf = (g, { y, height, gutter, width }) => {
    const V = volumeLayout(buckets, { start, end, gutter, width, height });
    g.appendChild(svg('rect', { class: 'field__lane', x: gutter, y, width: V.x(end) - gutter + 10, height, rx: 3 }));
    const hits = [];
    let anchorIndex = -1;
    const hot = (i) => {
      const b = V.bars[i];
      const raw = buckets[i];
      mount(card, h('p', { class: 'field__card-time' }, `${formatDateTime(raw.start)}`),
        h('p', { class: 'field__card-num' }, formatCount(b.total), h('span', null, b.total === 1 ? ' event' : ' events')),
        h('ul', { class: 'field__card-list' }, CLASSIFICATIONS.map((c) => h('li', null, glyph(c), h('span', null, classificationMeta(c).label), h('span', { class: 'num' }, formatCount(raw[c] || 0))))));
      card.classList.add('is-shown');
      const w = card.offsetWidth || 220;
      const hh = card.offsetHeight || 120;
      at(card, { x: Math.max(0, Math.min(b.x + b.slot / 2 - w / 2, width - w)), y: y - hh - 8 });
    };
    const open = (i) => {
      const b = V.bars[i];
      const range = bucketRange(buckets, i, isoOf(end));
      if (b?.total && onRange && range) onRange(range);
    };
    const sel = svg('rect', { class: 'field__select', x: 0, y, width: 0, height, rx: 3 });
    const shade = (a, b) => {
      const [lo, hi] = [Math.min(a, b), Math.max(a, b)];
      sel.setAttribute('x', V.bars[lo].x);
      sel.setAttribute('width', Math.max(2, V.bars[hi].x + V.bars[hi].slot - V.bars[lo].x));
    };
    const zoomTo = (a, b) => {
      const [lo, hi] = [Math.min(a, b), Math.max(a, b)];
      setRange({ start: V.bars[lo].start, end: V.bars[hi].end, zoomed: true });
    };
    V.bars.forEach((b, i) => {
      const segs = b.segments.map((s) => svg('rect', { class: ['vol__seg', `vol__seg--${s.key}`], x: b.x, y: y + s.y, width: b.w, height: s.h }));
      const hit = svg('rect', {
        class: 'vol__hit', x: b.x, y, width: b.slot, height, tabindex: i === V.bars.length - 1 ? '0' : '-1', role: 'button',
        'aria-label': `${formatDateTime(buckets[i].start)}: ${formatCount(b.total)} events. Enter opens them; Shift and an arrow key choose a range for the lanes.`,
      });
      hit.addEventListener('pointerenter', () => { if (anchorIndex < 0) hot(i); });
      hit.addEventListener('focus', () => hot(i));
      hit.addEventListener('blur', hideCard);
      hit.addEventListener('keydown', (e) => {
        const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(i); return; }
        const j = d ? Math.max(0, Math.min(V.bars.length - 1, i + d)) : e.key === 'Home' ? 0 : e.key === 'End' ? V.bars.length - 1 : -1;
        if (j < 0) return;
        e.preventDefault();
        if (e.shiftKey && d) {
          keyFrom = keyFrom < 0 ? i : keyFrom;
          keyFocus = j;
          zoomTo(keyFrom, j);
          return;
        }
        keyFrom = -1;
        hits.forEach((x, k) => x.setAttribute('tabindex', k === j ? '0' : '-1'));
        hits[j].focus();
      });
      hits.push(hit);
      g.append(...segs, hit);
    });
    g.insertBefore(sel, g.firstChild.nextSibling);
    if (range.zoomed) {
      const a = V.x(range.start);
      const b = V.x(range.end);
      sel.setAttribute('x', a);
      sel.setAttribute('width', Math.max(2, b - a));
    }
    // Drag to choose a range; a plain click opens the bucket's events.
    const indexAt = (e) => {
      const r = tracks.getBoundingClientRect();
      const mx = e.clientX - r.left;
      let k = V.bars.findIndex((b) => mx < b.x + b.slot);
      if (k < 0) k = V.bars.length - 1;
      return k;
    };
    g.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      anchorIndex = indexAt(e);
      g.setPointerCapture?.(e.pointerId);
    });
    g.addEventListener('pointermove', (e) => { if (anchorIndex >= 0) { hideCard(); shade(anchorIndex, indexAt(e)); } });
    g.addEventListener('pointerup', (e) => {
      if (anchorIndex < 0) return;
      const from = anchorIndex;
      const to = indexAt(e);
      anchorIndex = -1;
      if (from === to) open(from);
      else zoomTo(from, to);
    });
    g.addEventListener('pointercancel', () => { anchorIndex = -1; draw(lastWidth); });
    g.addEventListener('pointerleave', () => { if (anchorIndex < 0) hideCard(); });
    if (keyFocus >= 0) {
      const k = keyFocus;
      keyFocus = -1;
      hits.forEach((x, j) => x.setAttribute('tabindex', j === k ? '0' : '-1'));
      queueMicrotask(() => hits[k]?.focus());
    }
    return V;
  };
  let keyFrom = -1;
  let keyFocus = -1;
  let lastWidth = 0;

  function setRange(next) {
    range = next;
    whole.dataset.by = 'hand';
    draw(lastWidth);
  }
  whole.addEventListener('click', () => { keyFrom = -1; setRange({ start, end, zoomed: false }); tableBtn.focus({ preventScroll: true }); });

  function draw(width) {
    lastWidth = width;
    const phone = narrow();
    const lanes = fieldLanes(bySensor, listed, { max: phone ? 0 : 8 });
    const gutter = phone ? 0 : 132;
    // The lanes take what the first screen can give them.
    const vh = globalThis.innerHeight || 900;
    const roomy = phone ? 92 : Math.max(46, Math.min(118, (vh - 466) / Math.max(1, lanes.length) - 3));
    const laneHeight = Math.round(roomy);
    const few = listed.length <= 20;
    layout = fieldLayout({
      sessions: listed, lanes, start: range.start, end: range.end, width, laneHeight, gutter, inset: phone ? 20 : 0,
      // Strokes give way a little where there is less room for them.
      scale: phone ? 0.75 : few ? 1.25 : 1, labels: phone ? 3 : few ? 20 : 9, labelWidth, nameRows: few && !phone ? 2 : 1, nameQuiet: few,
    });
    const L = layout;
    const right = L.plot.x + L.plot.w + 10;
    const axisY = L.height + 16;
    const volY = range.zoomed ? L.height + 44 : L.height + 3;
    const volH = phone ? 40 : 46;
    const height = volY + volH + 20;
    for (const s of [base, tracks]) {
      s.setAttribute('viewBox', `0 0 ${width} ${height}`);
      s.setAttribute('width', String(width));
      s.setAttribute('height', String(height));
      s.replaceChildren();
    }
    plot.style.height = px(height);
    names.replaceChildren();
    tags.replaceChildren();
    anchors.length = 0;
    hotIndex = -1;
    tracks.classList.remove('is-active');
    tags.classList.remove('is-dim');
    hideCard();

    for (const l of L.lanes) base.appendChild(svg('rect', { class: 'field__lane', x: L.plot.x, y: l.y, width: right - L.plot.x, height: l.h, rx: 3 }));
    const ticks = timeTicks(range.start, range.end, Math.max(3, Math.floor(L.plot.w / 96)), zoneOffset(range.start));
    const tickRow = (list, xOf, y) => {
      for (const t of list) {
        const x = xOf(t.t);
        if (x > right - 46) continue;
        base.appendChild(svg('text', { class: 'field__tick', x, y, 'text-anchor': x < gutter + 12 ? 'start' : 'middle' }, tickLabel(t)));
      }
      base.appendChild(svg('text', { class: 'field__tick', x: right, y, 'text-anchor': 'end' }, range.end === end || y > axisY ? 'now' : tickLabel({ t: range.end, step: 0 })));
    };
    for (const t of ticks) base.appendChild(svg('line', { class: 'field__grid', x1: L.x(t.t), x2: L.x(t.t), y1: L.top, y2: L.height }));
    const size = buckets.length > 1 ? Date.parse(buckets[1].start) - Date.parse(buckets[0].start) : end - start;
    laneRipples(L.lanes, { start: range.start, end: range.end, x: L.x, size }).forEach((bars) => { if (bars.length) base.appendChild(svg('path', { class: 'field__ripple', d: bars.map((b) => `M${b.x} ${b.y}h${b.w}v${b.h}h${-b.w}z`).join('') })); });

    // Lane names are links to that decoy's or surface's events.
    L.lanes.forEach((l) => {
      const query = l.by === 'decoy' ? { sensor: l.key } : { kind: l.key };
      names.appendChild(at(h('a', { class: 'field__name', href: href('events', { ...query, since: isoOf(start).replace('.000Z', 'Z') }) },
        h(l.by === 'decoy' ? 'code' : 'span', { class: 'field__name-id' }, l.by === 'decoy' ? l.key : surfaceName(l.kind)),
        h('span', { class: 'field__name-sub' }, `${l.by === 'decoy' ? `${surfaceName(l.kind)}, ` : ''}${formatCount(l.events)}${phone ? '' : l.events === 1 ? ' event' : ' events'}`)), { y: l.y, h: l.h }));
    });
    // Pointing anywhere near a visit is enough: strokes are small. The link
    // under the pointer is one real link that follows the nearest visit.
    mount(grab);
    grab.removeAttribute('href');
    grab.appendChild(svg('circle', { r: REACH_PX, cx: -99, cy: -99 }));
    names.appendChild(at(h('span', { class: 'field__name field__name--axis' }, h('span', { class: 'field__name-sub' }, 'Events and signals')), { y: volY, h: volH }));
    if (!phone) base.appendChild(svg('text', { class: 'field__tick', x: 0, y: volY + volH + 15 }, `Times in ${zoneLabel(new Date(end))}`));

    if (range.zoomed) {
      tickRow(ticks, L.x, axisY);
      const V0 = L.plot.x + ((range.start - start) / (end - start)) * L.plot.w;
      const V1 = L.plot.x + ((range.end - start) / (end - start)) * L.plot.w;
      base.appendChild(svg('path', { class: 'field__funnel', d: `M${L.plot.x} ${L.height + 22}C${L.plot.x} ${volY - 6} ${V0} ${L.height + 28} ${V0} ${volY}H${V1}C${V1} ${L.height + 28} ${right} ${volY - 6} ${right} ${L.height + 22}z` }));
    }
    const g = svg('g', { class: 'vol', role: 'group', 'aria-label': 'Events over the whole window. Arrow keys move between time buckets.' });
    tracks.appendChild(g);
    if (buckets.length) volumeOf(g, { y: volY, height: volH, gutter, width });
    tickRow(timeTicks(start, end, Math.max(3, Math.floor(L.plot.w / 96)), zoneOffset(start)), (t) => L.plot.x + ((t - start) / (end - start)) * L.plot.w, volY + volH + 15);

    paintTracks(L.tracks, 0);
    whole.hidden = !range.zoomed;
    whole.textContent = 'Show the whole window';
    // The one signature moment: visits and names ink in left to right, once.
    for (const layer of [tracks, tags]) layer.classList.toggle('is-drawing', !drawn && L.tracks.length > 0);
    if (L.tracks.length) drawn = true;
    paintNote();
  }

  // ---- The same visits as a table ----
  const paintTable = () => mount(tableSlot,
    listed.length ? table({
      caption: 'Visits in the field',
      columns: [
        { label: 'Visit', lead: true, className: 'nowrap', sort: (s) => s.source, cell: (s) => h('a', { class: 'visit-link', href: isSessionId(s.id) ? href('sessions', s.id) : '#/sessions', 'data-row-link': '' }, trackGlyph(s), sourceName(s.source, { max: 24 })) },
        { label: 'Severity', sort: (s) => trackWeight(s.max_severity), sortFirst: 'desc', cell: (s) => sevChip(s.max_severity) },
        { label: 'Reading', cell: (s) => readingOf(s).short },
        { label: 'Protocols', cell: (s) => surfacesOf(s).map(surfaceName).join(', ') },
        { label: 'Events', num: true, sort: (s) => s.event_count, cell: (s) => formatCount(s.event_count) },
        { label: 'First seen', className: 'nowrap', sort: (s) => Date.parse(s.first_seen), sortFirst: 'desc', cell: (s) => timeEl(s.first_seen) },
        { label: 'Last seen', className: 'nowrap', sort: (s) => Date.parse(s.last_seen), sortFirst: 'desc', cell: (s) => timeEl(s.last_seen) },
      ],
      rows: listed,
    }) : h('p', { class: 'state' }, 'No visits in this window.'),
    h('details', { class: 'chart__table' }, h('summary', null, icon('chevron-right', { size: 'xs' }), 'Events per time bucket'),
      table({
        caption: 'Events per time bucket', stack: false,
        columns: [{ label: 'From', cell: (b) => formatDateTime(b.start) }, ...CLASSIFICATIONS.map((c) => ({ label: classificationMeta(c).label, num: true, cell: (b) => formatCount(b[c] || 0) }))],
        rows: buckets,
      })));
  tableBtn.addEventListener('click', () => {
    asTable = !asTable;
    tableBtn.setAttribute('aria-pressed', String(asTable));
    if (asTable) paintTable();
    plot.hidden = asTable;
    tableSlot.hidden = !asTable;
  });

  responsive(plot, draw, pageWidth);
  carryGlyph(el);

  return {
    el,
    // More visits arrived: they take free rows and nothing already drawn
    // moves, unless the lanes were still waiting for a first visit.
    add(more, { total: nextTotal, scanLimited: limited, scanned: nextScanned } = {}) {
      loading = false;
      if (limited !== undefined) scanLimited = limited;
      if (nextScanned) scanned = nextScanned;
      if (Number.isFinite(nextTotal)) grandTotal = nextTotal;
      const known = new Set(listed.map((s) => s.id));
      const fresh = more.filter((s) => !known.has(s.id));
      const first = !listed.length;
      listed.push(...fresh);
      if (first) { range = openRange(); draw(lastWidth); return; }
      const offset = layout.tracks.length;
      paintTracks(layout.add(fresh), offset);
      paintNote();
      if (asTable) paintTable();
    },
  };
}

// ---- A session's track ------------------------------------------------------------------------

const clockMs = (t) => `${formatClock(t)}.${String(new Date(Date.parse(t)).getUTCMilliseconds()).padStart(3, '0')}`;

// The steps of one visit. `stepHref(ev)` is where a step leads (null: not a
// link). `onHot(i)` follows the pointer and the focus; the returned hot(i)
// does the reverse, so a list beside the drawing and the drawing point at
// the same step.
export function sessionTrackView(d, { stepHref = () => null, onHot = () => {}, stageLabel = (s) => s, compact = false } = {}) {
  const timeline = Array.isArray(d?.timeline) ? d.timeline : [];
  const base = svg('svg', { class: 'visit__svg', role: 'group', 'aria-label': 'The visit step by step. Arrow keys move between steps; Enter opens one.', focusable: 'false' });
  const names = h('div', { class: 'field__names' });
  const stages = h('div', { class: 'visit__stages', 'aria-hidden': 'true' });
  const read = h('div', { class: 'field__card', 'aria-hidden': 'true' });
  const plot = h('div', { class: 'visit__plot' }, base, names, stages, read);
  const el = h('div', { class: ['visit', compact ? 'visit--compact' : ''] }, plot);
  if (!timeline.length) return { el, hot() {} };
  const tone = trackTone(d.max_severity);
  const texture = trackTexture(d);
  // Each part of a visit whose client changed has the texture of its reading.
  const parts = visitParts(d)?.parts || [];
  const textureOf = (seg) => (parts.length ? parts[Math.min(seg.part, parts.length - 1)].texture : texture);
  const weight = trackWeight(d.max_severity);
  let groups = [];
  let L = null;
  let drawn = false;

  const setHot = (i, on, tell = true) => {
    groups[i]?.classList.toggle('is-hot', on);
    if (tell) onHot(i, on);
    if (!on) { read.classList.remove('is-shown'); return; }
    const s = L.steps[i];
    const ev = s.ev;
    mount(read, h('p', { class: 'field__card-time' }, `Step ${i + 1}, ${clockMs(ev.time)} ${zoneLabel(new Date(ev.time))}`),
      h('p', { class: 'field__card-src' }, s.signal ? 'Linked by a rule' : evidence(ev.summary || '(no summary)', { max: 90 })),
      h('p', { class: 'field__card-meta' }, s.signal ? (ev.rule_ids || []).join(', ') : `${ev.sensor || ''}${(ev.rule_ids || []).length ? `, ${ev.rule_ids.join(', ')}` : ''}`));
    read.classList.add('is-shown');
    const w = read.offsetWidth || 260;
    const hh = read.offsetHeight || 80;
    const box = plot.clientWidth || L.width;
    const below = s.y + 16 + hh < L.height + 60;
    at(read, { x: Math.max(0, Math.min(s.x - w / 2, box - w)), y: below ? s.y + 16 : s.y - hh - 16 });
  };

  const draw = (width) => {
    const phone = (globalThis.innerWidth || 1200) < 720 || width < 560;
    const gutter = phone ? 0 : compact ? 112 : 132;
    const lanesIn = new Set(timeline.filter((e) => e.classification !== 'correlation_signal').map((e) => e.sensor)).size;
    L = sessionLayout(d, { width, gutter, drop: phone ? 10 : 0, laneHeight: phone ? 54 : compact ? 34 : lanesIn <= 2 ? 64 : lanesIn <= 4 ? 52 : 42, padRight: 16 });
    // Steps carry the number they have in the list while there is room.
    // On a phone the ones that fit are numbered, and the first always.
    const roomy = L.steps.length > 1 && L.steps.every((s, i) => !i || s.x - L.steps[i - 1].x >= 19);
    let lastNumber = -Infinity;
    const numberFits = (s) => {
      if (compact || s.signal || L.steps.length < 2 || !(roomy || (phone && s.x - lastNumber >= 19))) return false;
      lastNumber = s.x;
      return true;
    };
    const H = L.height + 24;
    base.setAttribute('viewBox', `0 0 ${width} ${H}`);
    base.setAttribute('width', String(width));
    base.setAttribute('height', String(H));
    base.replaceChildren();
    plot.style.height = px(H);
    names.replaceChildren();
    stages.replaceChildren();
    groups = [];
    const right = L.plot.x + L.plot.w + 16;
    const left = L.plot.x - 14;
    for (const l of L.lanes) {
      base.appendChild(svg('rect', { class: 'field__lane', x: left, y: l.y, width: right - left, height: l.h, rx: 3 }));
      names.appendChild(at(h('span', { class: 'field__name' }, h('code', { class: 'field__name-id' }, l.key), h('span', { class: 'field__name-sub' }, `${surfaceName(l.kind)}, ${formatCount(l.steps)} step${l.steps === 1 ? '' : 's'}`)), { y: l.y, h: l.h }));
    }
    L.stages.forEach((sp, i) => {
      if (i && L.stages.length <= 9) base.appendChild(svg('line', { class: 'visit__cut', x1: sp.x1, x2: sp.x1, y1: L.top + 4, y2: L.height }));
      const w = sp.x2 - sp.x1;
      const label = stageLabel(sp.stage);
      if (w > label.length * 6.6 + 12) stages.appendChild(at(h('span', { class: 'visit__stage' }, label), { x: sp.x1 + (i ? 6 : 0), y: L.top, w: w - 8 }));
    });
    const body = svg('g', { class: 'visit__line' });
    for (const seg of L.segments) body.appendChild(seg.quiet
      ? line(roundedPath(seg.points), { tone: 'quiet', texture: 'plain', weight: 1, className: 'tline--pause' })
      : line(seg.points.length === 2 && seg.points[0][1] === seg.points[1][1] ? railPath(seg.points[0][0], seg.points[1][0], seg.points[0][1], { texture: textureOf(seg), seed: seedOf(d.id) }) : roundedPath(seg.points), { tone, texture: textureOf(seg), weight }));
    base.appendChild(body);
    // Under the drawing: where the client changed, then the pauses and the
    // ends, each only where it does not run into one already there.
    const taken = [];
    const tick = (x, label, anchor = 'middle') => {
      const w = label.length * 6.3;
      const x1 = anchor === 'start' ? x : anchor === 'end' ? x - w : Math.max(left, Math.min(x - w / 2, right - w));
      if (taken.some((t) => x1 < t[1] + 10 && x1 + w > t[0] - 10)) return;
      taken.push([x1, x1 + w]);
      base.appendChild(svg('text', { class: 'field__tick', x: anchor === 'middle' ? x1 + w / 2 : x, y: L.height + 16, 'text-anchor': anchor === 'start' ? null : anchor }, label));
    };
    for (const c of L.changes) {
      base.appendChild(svg('line', { class: 'visit__change', x1: c.x, x2: c.x, y1: L.top + (L.stages.length ? 24 : 0), y2: L.height + 4 }));
      tick(c.x, c.ms ? `${formatDurationMs(c.ms)} quiet, then ${clientShort(c.client)}` : `then ${clientShort(c.client)}`);
    }
    for (const b of L.breaks) if (!L.changes.some((c) => c.x > b.x1 - 0.1 && c.x < b.x2 + 0.1)) tick((b.x1 + b.x2) / 2, `${formatDurationMs(b.ms)} quiet`);
    tick(left, clockMs(timeline[0].time), 'start');
    if (timeline.length > 1) tick(right, clockMs(timeline[timeline.length - 1].time), 'end');
    if (!phone) base.appendChild(svg('text', { class: 'field__tick', x: 0, y: L.height + 16 }, `Times in ${zoneLabel(new Date(timeline[0].time))}`));

    L.steps.forEach((s) => {
      const ev = s.ev;
      const to = isEventId(ev.event_id) ? stepHref(ev) : null;
      const rules = Array.isArray(ev.rule_ids) ? ev.rule_ids : [];
      const label = `Step ${s.i + 1} of ${L.steps.length}, ${clockMs(ev.time)}, ${s.signal ? 'linked by a rule' : ev.sensor || 'event'}${rules.length ? `, rules ${rules.join(' ')}` : ''}`;
      const inner = [
        svg('rect', { class: 'visit__hit', x: s.x - Math.max(6, s.r + 2), y: s.y - 16, width: Math.max(12, s.r * 2 + 4), height: 32 }),
        rules.length && !s.signal ? svg('circle', { class: 'visit__ring', cx: s.x, cy: s.y, r: s.r + 3.5 }) : null,
        mark(ev.classification, s.x, s.y, s.r),
        numberFits(s) ? svg('text', { class: 'visit__n', x: s.x, y: s.y + s.r + 14, 'text-anchor': 'middle' }, String(s.i + 1)) : null];
      const g = to
        ? svg('a', { class: 'visit__step', href: to, tabindex: s.i === 0 ? '0' : '-1', 'aria-label': label, 'data-step': '' }, inner)
        : svg('g', { class: 'visit__step', tabindex: s.i === 0 ? '0' : '-1', role: 'img', 'aria-label': label }, inner);
      g.addEventListener('pointerenter', () => setHot(s.i, true));
      g.addEventListener('pointerleave', () => setHot(s.i, false));
      g.addEventListener('focus', () => setHot(s.i, true));
      g.addEventListener('blur', () => setHot(s.i, false));
      g.addEventListener('keydown', (e) => {
        const j = e.key === 'ArrowRight' ? Math.min(groups.length - 1, s.i + 1) : e.key === 'ArrowLeft' ? Math.max(0, s.i - 1) : e.key === 'Home' ? 0 : e.key === 'End' ? groups.length - 1 : -1;
        if (j < 0) return;
        e.preventDefault();
        groups.forEach((x, k) => x.setAttribute('tabindex', k === j ? '0' : '-1'));
        groups[j].focus();
      });
      groups.push(g);
      base.appendChild(g);
    });
    base.classList.toggle('is-drawing', !drawn);
    drawn = true;
  };
  responsive(plot, draw, () => (compact ? pageWidth() * 0.6 : pageWidth()));
  return { el, hot: (i, on) => setHot(i, on, false) };
}

// ---- A campaign's route -------------------------------------------------------------------------

// Rows are visits, all starting at their own first step; strands join the
// same step from row to row. The caller supplies the table that says the
// same (ui/insight.js campaignScoreView).
export function campaignTrackView(c, { sessionHref, cap = 24 } = {}) {
  const all = (Array.isArray(c?.sessions) ? c.sessions : []).filter((s) => Array.isArray(s?.step_marks) && s.step_marks.length);
  if (all.length < 2 || !c.steps?.length) return null;
  const base = svg('svg', { class: 'visit__svg', role: 'group', 'aria-label': 'Every visit in this campaign, aligned to its first step. Arrow keys move between visits; Enter opens one.', focusable: 'false' });
  const names = h('div', { class: 'field__names' });
  const plot = h('div', { class: 'visit__plot' }, base, names);
  const more = h('button', { class: ['btn', 'btn--sm'], type: 'button' });
  const el = h('div', { class: ['visit', 'route'] }, plot, more);
  let shown = Math.min(cap, all.length);
  let lastWidth = 0;
  const draw = (width) => {
    lastWidth = width;
    const phone = width < 560;
    const gutter = phone ? 0 : 190;
    const rowHeight = phone ? 46 : 32;
    const L = campaignLayout({ sessions: all.slice(0, shown), steps: c.steps }, { width, gutter, rowHeight, top: 8 });
    base.setAttribute('viewBox', `0 0 ${width} ${L.height + 4}`);
    base.setAttribute('width', String(width));
    base.setAttribute('height', String(L.height + 4));
    plot.style.height = px(L.height + 4);
    base.replaceChildren();
    names.replaceChildren();
    base.appendChild(svg('rect', { class: 'field__lane', x: gutter, y: 0, width: width - gutter, height: L.height + 4, rx: 3 }));
    for (const s of L.strands) base.appendChild(svg('path', { class: 'route__strand', d: `M${s.x1} ${s.y1}C${s.x1} ${(s.y1 + s.y2) / 2} ${s.x2} ${(s.y1 + s.y2) / 2} ${s.x2} ${s.y2}` }));
    const links = [];
    L.rows.forEach((row, i) => {
      const s = row.session;
      const xs = row.marks.map((m) => m.x);
      const last = row.marks.reduce((a, m) => (m.x > a.x ? m : a));
      const body = [
        line(railPath(Math.min(...xs), Math.max(...xs), row.y, { texture: trackTexture(s), seed: seedOf(s.id) }), { tone: trackTone(s.max_severity), texture: trackTexture(s), weight: trackWeight(s.max_severity) }),
        svg('path', { class: 'thit', d: `M${Math.min(...xs)} ${row.y}H${Math.max(...xs)}` }),
        row.marks.map((m) => mark('interaction', m.x, m.y, 4)),
        svg('text', { class: 'visit__n', x: last.x + 9, y: row.y + 4 }, last.t > 0 ? `+${formatDurationMs(last.t)}` : ''),
      ];
      const label = `Visit from ${String(s.source ?? '')}: ${row.marks.length} of ${c.steps.length} shared steps in ${formatDurationMs(last.t)}. ${readingOf(s).phrase}.`;
      const a = isSessionId(s.id) ? svg('a', { class: 'ttrack', href: sessionHref(s.id), tabindex: i === 0 ? '0' : '-1', 'aria-label': label }, body) : svg('g', { class: 'ttrack' }, body);
      a.addEventListener('keydown', (e) => {
        const j = e.key === 'ArrowDown' ? i + 1 : e.key === 'ArrowUp' ? i - 1 : -1;
        if (j < 0 || j >= links.length) return;
        e.preventDefault();
        links.forEach((x, k) => x.setAttribute('tabindex', k === j ? '0' : '-1'));
        links[j].focus();
      });
      links.push(a);
      base.appendChild(a);
      names.appendChild(at(h('span', { class: ['field__name', 'route__who'] }, sourceName(s.source, { max: phone ? 28 : 20 })), { y: row.y - rowHeight / 2, h: rowHeight }));
    });
    // Each step is numbered once, where it first appears.
    c.steps.forEach((_, k) => {
      const m = L.rows.flatMap((row) => row.marks).find((q) => q.index === k);
      if (m) base.appendChild(svg('text', { class: 'visit__n', x: m.x, y: m.y - 8, 'text-anchor': 'middle' }, String(k + 1)));
    });
    more.hidden = shown >= all.length;
    more.textContent = `Draw all ${formatCount(all.length)} visits`;
  };
  more.addEventListener('click', () => { shown = all.length; draw(lastWidth); });
  responsive(plot, draw, pageWidth);
  carryGlyph(el);
  return el;
}
