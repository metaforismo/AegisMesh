// Draws lib/presence.js: a source's visits as a strip in a row, and large on
// its own page. The strip uses percentages, so it needs no measuring.

import { h, svg, mount } from '../lib/dom.js';
import { isSessionId } from '../lib/route.js';
import { formatBucketLabel, formatDateTime, formatRelative, timeZone, zoneLabel } from '../lib/format.js';
import { markPath, railPath, seedOf, strokeOf, timeTicks, trackDash } from '../lib/track.js';
import { stripVisits, visitsLayout } from '../lib/presence.js';
import { surfaceName, visitFacts, visitLabel, readingOf } from '../lib/visit.js';
import { sevChip } from './components.js';
import { trackGlyph } from './track.js';

const pc = (f) => `${Math.round(f * 1000) / 10}%`;
const px = (n) => `${Math.round(n * 10) / 10}px`;

// `first`/`last`: when the server says the source was first and last seen in
// this window, drawn as a hairline under the visits that are known.
// `ends` marks the two moments, where nothing between them is known.
export function visitStrip(visits, { start, end, first, last, ends = false } = {}) {
  const H = 20;
  const list = stripVisits(visits, start, end);
  const at = (t) => Math.max(0, Math.min(1, (Date.parse(t) - start) / Math.max(1, end - start)));
  const known = Number.isFinite(Date.parse(first)) && Number.isFinite(Date.parse(last));
  return svg('svg', { class: 'vstrip', height: H, 'aria-hidden': 'true', focusable: 'false' },
    svg('rect', { class: 'field__lane', x: 0, y: 0, width: '100%', height: H, rx: 3 }),
    svg('svg', { class: 'vstrip__in', x: 5, y: 0, width: '97%', height: H },
      known ? svg('line', { class: 'vstrip__span', x1: pc(at(first)), x2: pc(at(last)), y1: H / 2, y2: H / 2 }) : null,
      known && ends ? [first, last].map((t) => svg('line', { class: 'vstrip__end', x1: pc(at(t)), x2: pc(at(t)), y1: 5, y2: H - 5 })) : null,
      list.map((v) => {
        const rail = svg('line', { class: ['tline', `tline--${v.tone}`], x1: pc(v.x1), x2: pc(v.x2), y1: H / 2, y2: H / 2 });
        rail.style.strokeWidth = String(v.weight);
        const dash = trackDash(v.texture, v.weight);
        if (dash) rail.style.strokeDasharray = dash;
        return [v.x2 - v.x1 > 0.004 ? rail : null, svg('svg', { class: 'vstrip__mark', x: pc(v.x2), y: H / 2 }, svg('path', { class: ['tmark', `tmark--${v.mark || 'interaction'}`], d: markPath(v.mark || 'interaction', 0, 0, 3.2) }))];
      })));
}

// A clock time, or the day where one begins: over several days "00:00" says
// nothing.
export const tickLabel = (t, off = 0) => formatBucketLabel(new Date(t.t).toISOString(), t.step >= 86400e3 || (t.t + off) % 86400e3 === 0 ? '7d' : '24h');

// Every visit of one source on one time axis. `sessionHref(id)` where a
// visit leads. One tab stop; arrows move between visits.
export function visitsView(visits, { start, end, sessionHref }) {
  const base = svg('svg', { class: 'visit__svg', role: 'group', 'aria-label': 'Its visits in time order. Arrow keys move between them; Enter opens one.', focusable: 'false' });
  const names = h('div', { class: 'field__names' });
  const card = h('div', { class: 'field__card', 'aria-hidden': 'true' });
  const plot = h('div', { class: 'visit__plot' }, base, names, card);
  const el = h('div', { class: 'presence' }, plot);
  let width = 0;
  let drawn = false;
  const draw = (w) => {
    width = w;
    const phone = w < 640;
    const gutter = phone ? 0 : 132;
    const L = visitsLayout(visits, { start, end, width: w, gutter, laneHeight: 40 });
    const H = L.height + 22;
    base.setAttribute('viewBox', `0 0 ${w} ${H}`);
    base.setAttribute('width', String(w));
    base.setAttribute('height', String(H));
    plot.style.height = px(H);
    base.replaceChildren();
    names.replaceChildren();
    const right = L.plot.x + L.plot.w + 12;
    for (const l of L.lanes) {
      base.appendChild(svg('rect', { class: 'field__lane', x: gutter, y: l.y, width: right - gutter, height: l.h, rx: 3 }));
      const name = h('span', { class: 'field__name' }, h(l.by === 'decoy' ? 'code' : 'span', { class: 'field__name-id' }, l.by === 'decoy' ? l.key : surfaceName(l.key)), h('span', { class: 'field__name-sub' }, `${l.visits} visit${l.visits === 1 ? '' : 's'}`));
      name.style.top = px(l.y);
      name.style.height = px(l.h);
      names.appendChild(name);
    }
    const off = timeZone() === 'local' ? -new Date(start).getTimezoneOffset() * 60e3 : 0;
    for (const t of timeTicks(start, end, Math.max(3, Math.floor(L.plot.w / 100)), off)) {
      const x = L.x(t.t);
      base.appendChild(svg('line', { class: 'field__grid', x1: x, x2: x, y1: 0, y2: L.height }));
      if (x < right - 60 && x > gutter + 14) base.appendChild(svg('text', { class: 'field__tick', x, y: L.height + 16, 'text-anchor': 'middle' }, tickLabel(t, off)));
    }
    if (!phone) base.appendChild(svg('text', { class: 'field__tick', x: 0, y: L.height + 16 }, `Times in ${zoneLabel(new Date(end))}`));
    base.appendChild(svg('text', { class: 'field__tick', x: right, y: L.height + 16, 'text-anchor': 'end' }, end >= Date.now() - 120e3 ? 'now' : formatRelative(new Date(end).toISOString())));
    const links = [];
    L.tracks.forEach((t, i) => {
      const s = t.session;
      const body = [
        t.ys.map((y) => svg('path', { class: 'thit', d: `M${t.x1 - 5} ${y}H${t.x2 + 5}` })),
        t.ys.length > 1 ? svg('path', { class: 'tline tline--quiet tline--stem', d: `M${t.x1} ${t.ys[0]}V${t.ys[t.ys.length - 1]}` }) : null,
        t.x2 - t.x1 < 4 ? null : t.ys.map((y) => {
          const rail = svg('path', { class: ['tline', `tline--${t.tone}`], d: railPath(t.x1, t.x2, y, { texture: t.texture, seed: seedOf(s.id) }) });
          rail.style.strokeWidth = String(t.weight);
          const dash = trackDash(t.texture, t.weight);
          if (dash) rail.style.strokeDasharray = dash;
          return rail;
        }),
        // A visit is minutes on an axis of days: the stroke is what is seen.
        t.ys.map((y) => {
          const [sw, tall] = strokeOf(t.tone, 1.2);
          const stroke = svg('path', { class: ['tline', `tline--${t.tone}`], d: `M${t.x1} ${y - tall / 2}V${y + tall / 2}` });
          stroke.style.strokeWidth = String(sw);
          return stroke;
        }),
        t.ys.map((y) => svg('path', { class: ['tmark', `tmark--${t.mark}`], d: markPath(t.mark, t.x2, y, 4) }))];
      const label = visitLabel(s, { from: formatDateTime(s.first_seen), to: formatDateTime(s.last_seen) });
      const a = isSessionId(s.id) ? svg('a', { class: 'ttrack', href: sessionHref(s.id), tabindex: '-1', 'aria-label': label }, body) : svg('g', { class: 'ttrack' }, body);
      const on = () => {
        a.classList.add('is-hot');
        mount(card, h('div', { class: 'field__card-top' }, trackGlyph(s, { width: 96, height: 26 }), sevChip(s.max_severity)), h('p', null, visitFacts(s)), h('p', { class: 'field__card-meta' }, `${readingOf(s).phrase}. ${formatDateTime(s.first_seen)}`));
        card.classList.add('is-shown');
        const cw = card.offsetWidth || 260;
        card.style.left = px(Math.max(0, Math.min(t.x2 - cw / 2, w - cw)));
        card.style.top = px(t.ys[t.ys.length - 1] + 14);
      };
      const offHot = () => { a.classList.remove('is-hot'); card.classList.remove('is-shown'); };
      a.addEventListener('pointerenter', on);
      a.addEventListener('pointerleave', offHot);
      a.addEventListener('focus', on);
      a.addEventListener('blur', offHot);
      a.addEventListener('keydown', (e) => {
        const j = e.key === 'ArrowRight' ? i + 1 : e.key === 'ArrowLeft' ? i - 1 : e.key === 'Home' ? 0 : e.key === 'End' ? links.length - 1 : -1;
        if (j < 0 || j >= links.length) return;
        e.preventDefault();
        links.forEach((x, k) => x.setAttribute('tabindex', k === j ? '0' : '-1'));
        links[j].focus();
      });
      links.push(a);
      base.appendChild(a);
    });
    links[links.length - 1]?.setAttribute('tabindex', '0');
    base.classList.toggle('is-drawing', !drawn);
    drawn = true;
  };
  const vw = globalThis.innerWidth || 1200;
  draw(Math.min(vw, 1760) - (vw < 720 ? 32 : 48));
  if (typeof ResizeObserver === 'function') new ResizeObserver((entries) => { const w = Math.floor(entries[0].contentRect.width); if (w > 40 && Math.abs(w - width) > 1) draw(w); }).observe(plot);
  return el;
}
