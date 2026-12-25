// Draws lib/playbook.js: a campaign's route small, for the list, and large
// with every visit compared under it. Step shapes and source keys are HTML
// evidence laid over the drawing, never SVG text.

import { h, svg, mount } from '../lib/dom.js';
import { isSessionId } from '../lib/route.js';
import { formatCount, formatDurationMs } from '../lib/format.js';
import { markPath, railPath, roundedPath, seedOf, trackDash, trackTexture, trackTone, trackWeight } from '../lib/track.js';
import { routeLayout, compareRows, paceScale, routeSpread } from '../lib/playbook.js';
import { readingOf, surfaceName } from '../lib/visit.js';
import { evidence, sourceName, segmented } from './components.js';
import { trackKey } from './track.js';

const px = (n) => `${Math.round(n * 10) / 10}px`;

function routeLine(L, severity, className = '') {
  const el = svg('path', { class: ['tline', `tline--${trackTone(severity)}`, className], d: roundedPath(L.points, 6) });
  el.style.strokeWidth = String(Math.min(2.5, trackWeight(severity)));
  return el;
}
// A step every visit took is solid; one only some took is a ring.
const stop = (s, r) => svg('path', { class: s.share !== null && !s.all ? 'rstop rstop--some' : 'rstop', d: markPath('interaction', s.x, s.y, r) });

// The route at the size of a row. Decorative: the row carries the words.
export function playbookGlyph(c, { width = 264 } = {}) {
  const L = routeLayout(c.steps, { total: c.sessionCount, x0: 34, width: width - 34, laneHeight: 15, laneGap: 2 });
  return svg('svg', { class: 'rglyph', viewBox: `0 0 ${width} ${L.height}`, width, height: L.height, 'aria-hidden': 'true', focusable: 'false' },
    L.lanes.map((l) => [svg('rect', { class: 'field__lane', x: 34, y: l.y, width: width - 34, height: l.h, rx: 2 }), svg('text', { class: 'field__tick', x: 0, y: l.y + 11.5 }, surfaceName(l.kind).slice(0, 5))]),
    routeLine(L, c.maxSeverity),
    L.stops.map((s) => stop(s, Math.min(3.5, L.col / 3))));
}

// The route, then the visits. `onStep(i, on)` follows the pointer over a
// step; the returned hot(i, on) does the reverse.
export function playbookView(c, { sessionHref, cap = 24, onStep = () => {} } = {}) {
  const n = c.steps.length;
  const unsure = new Set(c.steps.flatMap((s, i) => (s.unknown ? [i] : [])));
  const all = compareRows(c.sessions, n, { xOf: () => 0, unsure }).rows;
  const spread = routeSpread(all, n);
  let mode = 'steps';
  // A few over the cap are not worth a button.
  let shown = all.length <= cap + 6 ? all.length : cap;
  let width = 0;
  let drawn = false;
  const base = svg('svg', { class: 'visit__svg', role: 'group', 'aria-label': 'The shared route, then every visit on the same steps. Arrow keys move between visits; Enter opens one.', focusable: 'false' });
  const over = h('div', { class: 'route__over' });
  const plot = h('div', { class: 'visit__plot' }, base, over);
  const note = h('p', { class: 'field__note' });
  const modeSlot = h('div');
  const more = h('button', { class: ['btn', 'btn--sm'], type: 'button' });
  const el = h('section', { class: 'route', 'aria-label': 'The route and who took it' },
    h('div', { class: 'field__bar' }, note, h('div', { class: 'field__tools' }, trackKey(), all.length ? modeSlot : null)),
    plot, more);
  const bands = [];

  const hot = (i, on, tell = false) => {
    bands[i]?.classList.toggle('is-hot', on);
    if (tell) onStep(i, on);
  };
  const place = (node, x, y, w) => {
    node.style.left = px(x);
    node.style.top = px(y);
    if (w !== undefined) node.style.width = px(w);
    over.appendChild(node);
  };

  const paintNote = () => {
    const listed = c.sessions.length < c.sessionCount ? `${formatCount(all.length)} of ${formatCount(c.sessionCount)} visits compared.` : '';
    note.textContent = all.length
      ? `${spread.text}, in ${formatDurationMs(spread.quick)}${spread.slow > spread.quick ? ` to ${formatDurationMs(spread.slow)}` : ''}.${listed ? ` ${listed}` : ''}`
      : 'This server does not say which visit took which step.';
  };
  const paintMode = () => mount(modeSlot, segmented({ label: 'Line the visits up by', options: [['steps', 'By step'], ['time', 'By time']], value: mode, onChange: (m) => { mode = m; paintMode(); draw(width); } }));

  function draw(w) {
    width = w;
    const phone = w < 640;
    const gutter = phone ? 0 : 172;
    const right = phone ? 0 : 76;
    const plotW = w - gutter - right;
    const x0 = gutter;
    const L = routeLayout(c.steps, { total: c.sessionCount, x0, width: plotW, laneHeight: phone ? 32 : 26, laneGap: 3, drop: phone ? 6 : 0 });
    const words = L.col >= 74;
    const labelH = words ? 30 : 20;
    const rowHeight = phone ? 42 : 26;
    const timed = mode === 'time' && all.length > 0;
    const scale = timed ? paceScale(all.map((r) => r.session), n, { x0: x0 + 10, width: plotW - 20 }) : null;
    const rowsTop = L.height + labelH + (timed ? 22 : 6);
    const R = compareRows(all.slice(0, shown).map((r) => r.session), n, { xOf: (m) => (timed ? scale.x(m.t) : L.stops[m.i].x), top: rowsTop, rowHeight, unsure });
    const H = rowsTop + R.height + 4;
    base.setAttribute('viewBox', `0 0 ${w} ${H}`);
    base.setAttribute('width', String(w));
    base.setAttribute('height', String(H));
    plot.style.height = px(H);
    base.replaceChildren();
    over.replaceChildren();
    bands.length = 0;

    // The columns, so a step can be followed from the route down the rows.
    const columns = svg('g', { 'aria-hidden': 'true' });
    L.stops.forEach((s) => {
      const band = svg('rect', { class: 'route__col', x: s.x - L.col / 2, y: 0, width: L.col, height: timed ? L.height + labelH - 6 : H, rx: 3 });
      band.addEventListener('pointerenter', () => hot(s.i, true, true));
      band.addEventListener('pointerleave', () => hot(s.i, false, true));
      bands.push(band);
      columns.appendChild(band);
    });
    for (const l of L.lanes) {
      base.appendChild(svg('rect', { class: 'field__lane', x: x0, y: l.y, width: plotW, height: l.h, rx: 3 }));
      base.appendChild(svg('text', { class: 'route__lane-name', x: phone ? 6 : 0, y: phone ? l.y + 13 : l.y + l.h / 2 + 4 }, surfaceName(l.kind)));
    }
    base.appendChild(columns);
    base.appendChild(routeLine(L, c.maxSeverity, 'route__main'));
    L.stops.forEach((s) => base.appendChild(stop(s, Math.min(6, L.col / 3.2))));
    L.stops.forEach((s) => {
      if (words) place(h('span', { class: 'route__label' }, evidence(c.steps[s.i].shape || 'step', { max: 60 })), s.x - L.col / 2 + 3, L.height + 6, L.col - 6);
      else if (L.col >= 20 || s.i === 0 || s.i % 5 === 4) base.appendChild(svg('text', { class: 'visit__n', x: s.x, y: L.height + 15, 'text-anchor': 'middle' }, String(s.i + 1)));
    });
    if (timed) for (const t of scale.ticks) {
      base.appendChild(svg('line', { class: 'field__grid', x1: t.x, x2: t.x, y1: rowsTop, y2: H - 4 }));
      base.appendChild(svg('text', { class: 'field__tick', x: t.x, y: rowsTop - 5, 'text-anchor': t.t ? 'middle' : 'start' }, t.t ? `+${formatDurationMs(t.t)}` : 'first step'));
    }

    const links = [];
    R.rows.forEach((row, i) => {
      const s = row.session;
      const texture = trackTexture(s);
      const weight = trackWeight(s.max_severity);
      const y = phone ? row.y + 9 : row.y;
      const rail = svg('path', { class: ['tline', `tline--${trackTone(s.max_severity)}`], d: railPath(row.from, row.to, y, { texture, seed: seedOf(s.id) }) });
      rail.style.strokeWidth = String(weight);
      if (trackDash(texture, weight)) rail.style.strokeDasharray = trackDash(texture, weight);
      const label = `Visit from ${String(s.source ?? '')}: ${row.skipped.length ? `${n - row.skipped.length} of ${n} steps, without step ${row.skipped.map((k) => k + 1).join(', ')}` : row.unknown.length ? `${n - row.unknown.length} of ${n} steps` : `all ${n} steps`}${row.unknown.length ? `, not known for step ${row.unknown.map((k) => k + 1).join(', ')}` : ''}, in ${formatDurationMs(row.took)}. ${readingOf(s).phrase}.`;
      const body = [
        svg('rect', { class: 'route__hit', x: 0, y: row.y - rowHeight / 2, width: w, height: rowHeight, rx: 4 }), rail,
        timed ? null : row.skipped.filter((k) => k < n).map((k) => svg('path', { class: 'route__skip', d: markPath('interaction', L.stops[k].x, y, 3) })),
        timed ? null : row.unknown.filter((k) => k < n).map((k) => svg('text', { class: 'visit__n', x: L.stops[k].x, y: y + 4, 'text-anchor': 'middle' }, '?')),
        row.marks.map((m) => svg('path', { class: 'rstop', d: markPath('interaction', m.x, y, 3.5) })),
        svg('text', { class: 'route__took', x: w, y: (phone ? row.y - 8 : row.y) + 4, 'text-anchor': 'end' }, formatDurationMs(row.took))];
      const a = isSessionId(s.id)
        ? svg('a', { class: 'route__row', href: sessionHref(s.id), tabindex: i === 0 ? '0' : '-1', 'aria-label': label }, body)
        : svg('g', { class: 'route__row', role: 'img', 'aria-label': label }, body);
      a.addEventListener('keydown', (e) => {
        const j = e.key === 'ArrowDown' ? i + 1 : e.key === 'ArrowUp' ? i - 1 : e.key === 'Home' ? 0 : e.key === 'End' ? links.length - 1 : -1;
        if (j < 0 || j >= links.length) return;
        e.preventDefault();
        links.forEach((x, k) => x.setAttribute('tabindex', k === j ? '0' : '-1'));
        links[j].focus();
      });
      links.push(a);
      base.appendChild(a);
      place(h('span', { class: 'route__src' }, sourceName(s.source, { max: phone ? 34 : 24 })), 0, row.y - (phone ? 20 : 10), phone ? undefined : gutter - 14);
    });
    more.hidden = shown >= all.length;
    more.textContent = `Compare all ${formatCount(all.length)} visits`;
    base.classList.toggle('is-drawing', !drawn);
    drawn = true;
  }
  more.addEventListener('click', () => { shown = all.length; draw(width); });
  paintNote();
  paintMode();
  const vw = globalThis.innerWidth || 1200;
  draw(Math.min(vw, 1760) - (vw < 720 ? 32 : 48));
  if (typeof ResizeObserver === 'function') new ResizeObserver((entries) => { const w = Math.floor(entries[0].contentRect.width); if (w > 40 && Math.abs(w - width) > 1) draw(w); }).observe(plot);
  return { el, hot: (i, on) => hot(i, on), rows: all.length };
}
