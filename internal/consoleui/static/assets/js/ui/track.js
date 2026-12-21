// Draws lib/track.js: the glyph, the field, a session's track and a
// campaign's route. Geometry and grammar live there; this file only turns it
// into SVG and wires the pointer and the keyboard.
//
// Rules: text an attacker controls (sources, summaries, step shapes) is HTML
// evidence laid over the drawing, never SVG text; one tab stop per drawing
// with arrow keys inside it; every drawing has a table that says the same.

import { h, svg, mount } from '../lib/dom.js';
import { href, isSessionId, isEventId } from '../lib/route.js';
import { CLASSIFICATIONS, classificationMeta } from '../lib/taxonomy.js';
import { formatClock, formatCount, formatDateTime, formatDurationMs, formatRelative, zoneLabel, timeZone, truncate } from '../lib/format.js';
import {
  trackDash, railPath, markPath, seedOf, glyphLayout, fieldLanes, fieldRange, fieldLayout, trackOrder, laneRipples, volumeLayout, timeTicks,
  sessionLayout, roundedPath, campaignLayout, trackWeight, trackTone, trackTexture,
} from '../lib/track.js';
import { bucketRange } from '../lib/chart.js';
import { readingOf, surfaceName, visitFacts, visitLabel } from '../lib/visit.js';
import { evidence, glyph, sevChip, table, timeEl, anchorPopover } from './components.js';
import { icon } from './icons.js';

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

const shortClock = (t) => formatClock(isoOf(t)).slice(0, 5);

function mark(cls, x, y, r, className = '') {
  return svg('path', { class: ['tmark', `tmark--${CLASSIFICATIONS.includes(cls) ? cls : 'interaction'}`, className], d: markPath(cls, x, y, r) });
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
  const point = g.x2 - g.x1 < 6;
  return svg('svg', { class: 'tglyph', viewBox: `0 0 ${width} ${height}`, 'aria-hidden': 'true', focusable: 'false' },
    g.lanes.map((l) => svg('line', { class: 'tglyph__lane', x1: 0, x2: width, y1: l.y, y2: l.y })),
    g.ys.length > 1 ? line(`M${g.x1} ${g.ys[0]}V${g.ys[g.ys.length - 1]}`, { ...opts, weight: 1, texture: 'plain', className: 'tline--stem' }) : null,
    point ? null : g.ys.map((y) => line(railPath(g.x1, g.x2, y, { texture: g.texture, seed: seedOf(s?.id), amp: 1 }), opts)),
    g.ys.map((y) => mark(g.mark, g.x2, y, 2.5)));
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

let keySeq = 0;
export function trackKey() {
  const id = `track-key-${++keySeq}`;
  const sample = (texture, weight, tone) => svg('svg', { class: 'tkey__line', viewBox: '0 0 44 12', 'aria-hidden': 'true', focusable: 'false' }, line(railPath(2, 42, 6, { texture, seed: 41 }), { texture, weight, tone }));
  const row = (sampleEl, term, text) => h('li', null, h('span', { class: 'tkey__sample' }, sampleEl), h('span', null, h('strong', null, term), text ? h('span', { class: 'tkey__text' }, text) : null));
  const btn = h('button', { class: ['btn', 'btn--quiet', 'btn--sm'], type: 'button', popovertarget: id }, icon('help', { size: 'sm' }), 'How to read this');
  const pop = h('div', { class: ['menu', 'tkey'], id, popover: 'auto', tabindex: '-1', 'aria-label': 'How to read the drawing' },
    h('p', { class: 'tkey__lead' }, 'Each line is one visit, on the decoys it touched, from its first event to its last. A thin upright joins the decoys one visit touched; the list does not say in which order.'),
    h('p', { class: 'tkey__head' }, 'What the line looks like: how the visit reads'),
    h('ul', { class: 'tkey__list' },
      row(sample('plain', 1.5, 'quiet'), 'No clear reading'),
      row(sample('auto', 1.5, 'quiet'), 'Reads as automated'),
      row(sample('agent', 1.5, 'quiet'), 'Reads as a possible AI agent'),
      row(sample('person', 1.5, 'quiet'), 'Reads as a person')),
    h('p', { class: 'tkey__head' }, 'How heavy it is: the highest severity'),
    h('ul', { class: 'tkey__list' },
      row(sample('plain', trackWeight(''), 'quiet'), 'None, info or low'),
      row(sample('plain', trackWeight('medium'), 'medium'), 'Medium'),
      row(sample('plain', trackWeight('high'), 'high'), 'High'),
      row(sample('plain', trackWeight('critical'), 'critical'), 'Critical')),
    h('p', { class: 'tkey__head' }, 'The mark at the end: the most telling thing it did'),
    h('ul', { class: 'tkey__list' },
      row(glyph('interaction'), 'Only used a decoy'),
      row(glyph('canary_invocation'), 'Touched a canary'),
      row(glyph('correlation_signal'), 'Linked across decoys by a rule')),
    h('p', { class: 'tkey__note' }, 'A reading describes pace and rules. It is not a verdict about who is behind a visit. ', h('a', { href: '#/guide?t=automation' }, 'More in the guide')));
  anchorPopover(pop, btn, { align: 'right' });
  return [btn, pop];
}

// ---- The field ---------------------------------------------------------------------------

const LABEL_CHARS = 22;
const labelWidth = (s) => Math.min(LABEL_CHARS, Array.from(String(s?.source ?? '')).length) * 7.3 + 12;

function visitCard(s) {
  const r = readingOf(s);
  return [
    h('div', { class: 'field__card-top' }, trackGlyph(s, { width: 96, height: 26 }), sevChip(s.max_severity)),
    h('p', { class: 'field__card-src' }, evidence(s.source, { max: 40 })),
    h('p', null, visitFacts(s)),
    h('p', { class: 'field__card-meta' }, `${r.phrase}. Last seen ${formatRelative(s.last_seen)}.`)];
}

// `lanes`: the overview's by_sensor. `buckets`: the overview's buckets.
// `more`: the server holds visits that were not listed. onRange({ since,
// until }) opens the events of one bucket. `tools`: extra controls for the
// row above the drawing.
export function fieldView({ sessions, total, lanes: bySensor, buckets, start, end, loading = false, scanLimited = false, onRange, tools = null }) {
  const listed = [...sessions];
  let grandTotal = Number(total) || listed.length;
  const narrow = () => (globalThis.innerWidth || 1200) < 720;
  let range = fieldRange(listed, start, end);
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
    h('div', { class: 'field__bar' }, note, h('div', { class: 'field__tools' }, whole, trackKey(), tableBtn, tools)),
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
    const parts = [range.zoomed && whole.dataset.by === 'hand' ? `${formatCount(shown)} of ${formatCount(inView)} visits in these hours drawn.` : shown === grandTotal ? `All ${formatCount(grandTotal)} visits drawn.` : `${formatCount(shown)} of ${formatCount(grandTotal)} visits drawn, most telling first.`];
    if (scanLimited && known > start + 60e3) parts.push(`Before ${shortClock(known)} only counts are known.`);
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
  const paintTracks = (list, offset) => {
    list.forEach((t, k) => {
      const i = offset + k;
      const s = t.session;
      const seed = seedOf(s.id);
      const ys = t.rails.map((r) => r.y);
      const opts = { tone: t.tone, texture: t.texture, weight: t.weight };
      const body = [
        ys.map((y) => svg('path', { class: 'thit', d: `M${t.x1 - 4} ${y}H${t.x2 + 6}` })),
        ys.length > 1 ? line(`M${t.x1} ${Math.min(...ys)}V${Math.max(...ys)}`, { ...opts, tone: 'quiet', weight: 1, texture: 'plain', className: 'tline--stem' }) : null,
        t.point ? null : ys.map((y) => line(railPath(t.x1, t.x2, y, { texture: t.texture, seed }), opts)),
        ys.map((y) => mark(t.mark, t.x2, y, t.head)),
      ];
      const a = isSessionId(s.id)
        ? svg('a', { class: 'ttrack', href: href('sessions', s.id), tabindex: '-1', 'aria-label': visitLabel(s, { from: formatDateTime(s.first_seen), to: formatDateTime(s.last_seen) }) }, body)
        : svg('g', { class: 'ttrack' }, body);
      const on = () => { tracks.classList.add('is-active'); tags.classList.add('is-dim'); a.classList.add('is-hot'); showCard(t); };
      const off = () => { tracks.classList.remove('is-active'); tags.classList.remove('is-dim'); a.classList.remove('is-hot'); hideCard(); };
      a.addEventListener('pointerenter', on);
      a.addEventListener('pointerleave', off);
      a.addEventListener('focus', on);
      a.addEventListener('blur', off);
      a.addEventListener('keydown', (e) => step(e, i));
      anchors[i] = a;
      tracks.appendChild(a);
      if (t.label) tags.appendChild(at(h('span', { class: ['field__tag', `field__tag--${t.tone}`] }, evidence(truncate(s.source, LABEL_CHARS))), { x: t.label.x, y: t.label.y }));
    });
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
    const roomy = phone ? 74 : Math.max(46, Math.min(118, (vh - 440) / Math.max(1, lanes.length) - 3));
    const laneHeight = Math.round(roomy);
    const few = listed.length <= 12;
    layout = fieldLayout({
      sessions: listed, lanes, start: range.start, end: range.end, width, laneHeight, gutter,
      rowHeight: few ? 11 : 6, foot: phone ? 11 : 12, maxTracks: phone ? 48 : 140, labels: phone ? 3 : few ? 12 : 9, labelWidth,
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
    for (const t of ticks) base.appendChild(svg('line', { class: 'field__grid', x1: L.x(t.t), x2: L.x(t.t), y1: 0, y2: L.height }));
    const size = buckets.length > 1 ? Date.parse(buckets[1].start) - Date.parse(buckets[0].start) : end - start;
    laneRipples(L.lanes, { start: range.start, end: range.end, x: L.x, size, height: phone ? 9 : 10 }).forEach((bars) => bars.forEach((b) => base.appendChild(svg('rect', { class: 'field__ripple', x: b.x, y: b.y, width: b.w, height: b.h }))));

    // Lane names are links to that decoy's or surface's events.
    L.lanes.forEach((l) => {
      const query = l.by === 'decoy' ? { sensor: l.key } : { kind: l.key };
      names.appendChild(at(h('a', { class: 'field__name', href: href('events', { ...query, since: isoOf(start).replace('.000Z', 'Z') }) },
        h(l.by === 'decoy' ? 'code' : 'span', { class: 'field__name-id' }, l.by === 'decoy' ? l.key : surfaceName(l.kind)),
        h('span', { class: 'field__name-sub' }, `${l.by === 'decoy' ? `${surfaceName(l.kind)}, ` : ''}${formatCount(l.events)}${phone ? '' : l.events === 1 ? ' event' : ' events'}`)), { y: l.y, h: l.h }));
    });
    names.appendChild(at(h('span', { class: 'field__name field__name--axis' }, h('span', { class: 'field__name-sub' }, 'All events')), { y: volY, h: volH }));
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
    // The one signature moment: tracks draw left to right, once.
    tracks.classList.toggle('is-drawing', !drawn && L.tracks.length > 0);
    if (L.tracks.length) drawn = true;
    paintNote();
  }

  // ---- The same visits as a table ----
  const paintTable = () => mount(tableSlot,
    listed.length ? table({
      caption: 'Visits in the field',
      columns: [
        { label: 'Visit', lead: true, className: 'nowrap', sort: (s) => s.source, cell: (s) => h('a', { class: 'visit-link', href: isSessionId(s.id) ? href('sessions', s.id) : '#/sessions', 'data-row-link': '' }, trackGlyph(s), evidence(s.source, { max: 24 })) },
        { label: 'Severity', sort: (s) => trackWeight(s.max_severity), sortFirst: 'desc', cell: (s) => sevChip(s.max_severity) },
        { label: 'Reading', cell: (s) => readingOf(s).short },
        { label: 'Surfaces', cell: (s) => (s.sensor_kinds || []).map(surfaceName).join(', ') },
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
    add(more, { total: nextTotal, scanLimited: limited } = {}) {
      loading = false;
      if (limited !== undefined) scanLimited = limited;
      if (Number.isFinite(nextTotal)) grandTotal = nextTotal;
      const known = new Set(listed.map((s) => s.id));
      const fresh = more.filter((s) => !known.has(s.id));
      const first = !listed.length;
      listed.push(...fresh);
      if (first) { range = fieldRange(listed, start, end); draw(lastWidth); return; }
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
    const numbered = !compact && !phone && L.steps.length > 1 && L.steps.every((s, i) => !i || s.x - L.steps[i - 1].x >= 19);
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
      : line(seg.points.length === 2 && seg.points[0][1] === seg.points[1][1] ? railPath(seg.points[0][0], seg.points[1][0], seg.points[0][1], { texture, seed: seedOf(d.id) }) : roundedPath(seg.points), { tone, texture, weight }));
    base.appendChild(body);
    let lastLabel = -Infinity;
    for (const b of L.breaks) {
      const label = `${formatDurationMs(b.ms)} quiet`;
      const mid = (b.x1 + b.x2) / 2;
      if (mid - lastLabel < 78) continue;
      lastLabel = mid;
      base.appendChild(svg('text', { class: 'field__tick', x: mid, y: L.height + 16, 'text-anchor': 'middle' }, label));
    }
    const first = clockMs(timeline[0].time);
    const last = clockMs(timeline[timeline.length - 1].time);
    const clear = (x, half) => L.breaks.every((b) => Math.abs((b.x1 + b.x2) / 2 - x) > half + 40);
    if (clear(left + 34, 34)) base.appendChild(svg('text', { class: 'field__tick', x: left, y: L.height + 16 }, first));
    if (timeline.length > 1 && clear(right - 34, 34)) base.appendChild(svg('text', { class: 'field__tick', x: right, y: L.height + 16, 'text-anchor': 'end' }, last));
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
        numbered && !s.signal ? svg('text', { class: 'visit__n', x: s.x, y: s.y + s.r + 14, 'text-anchor': 'middle' }, String(s.i + 1)) : null];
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
      names.appendChild(at(h('span', { class: ['field__name', 'route__who'] }, evidence(s.source, { max: phone ? 28 : 20 })), { y: row.y - rowHeight / 2, h: rowHeight }));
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
