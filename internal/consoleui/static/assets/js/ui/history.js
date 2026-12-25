// A visitor's remembered visits on one line, over the time the memory
// covers: how often it came back, how far apart, and which one this is. The
// strokes are the Field's. The rows under it say the same in words, so the
// drawing is hidden from assistive technology.

import { h, svg } from '../lib/dom.js';
import { dayLabel, timeZone } from '../lib/format.js';
import { strokeOf, timeTicks, trackTone } from '../lib/track.js';
import { tickLabel } from './presence.js';

const pc = (f) => `${Math.round(f * 1000) / 10}%`;
const H = 40;

export function historyStrip(visits, { start, end = Date.now(), first = '', isThis = () => false } = {}) {
  const a = Math.min(Date.parse(start) || end, ...visits.map((v) => Date.parse(v.first_seen)));
  if (!visits.length || !(end > a)) return null;
  const at = (t) => Math.max(0, Math.min(1, ((typeof t === 'number' ? t : Date.parse(t)) - a) / (end - a)));
  const oldest = visits.reduce((m, v) => Math.min(m, Date.parse(v.first_seen)), Infinity);
  const off = timeZone() === 'local' ? -new Date(a).getTimezoneOffset() * 60e3 : 0;
  const ticks = timeTicks(a, end, 7, off).filter((t) => at(t.t) > 0.12 && at(t.t) < 0.94);
  return h('div', { class: 'history', 'aria-hidden': 'true' },
    svg('svg', { class: 'history__svg', height: H + 18, focusable: 'false' },
      svg('rect', { class: 'field__lane', x: 0, y: 0, width: '100%', height: H, rx: 3 }),
      svg('svg', { class: 'history__in', x: 8, y: 0, width: '98%', height: H + 18 },
        ticks.map((t) => [
          svg('line', { class: 'field__grid', x1: pc(at(t.t)), x2: pc(at(t.t)), y1: 0, y2: H }),
          // On a narrow strip the days beside its ends would run into their words.
          svg('text', { class: ['field__tick', at(t.t) < 0.19 || at(t.t) > 0.85 ? 'history__edge' : ''], x: pc(at(t.t)), y: H + 14, 'text-anchor': 'middle' }, tickLabel(t, off))]),
        // Visits older than the ones kept one by one: from the first of them.
        Date.parse(first) < oldest ? svg('line', { class: 'vstrip__span', x1: pc(at(first)), x2: pc(at(oldest)), y1: H / 2, y2: H / 2 }) : null,
        [...visits].reverse().map((v) => {
          const [w, tall] = strokeOf(trackTone(v.max_severity), 1.25);
          const x = pc(at(v.first_seen));
          const mine = isThis(v);
          const stroke = svg('line', { class: ['tline', `tline--${trackTone(v.max_severity)}`], x1: x, x2: x, y1: H / 2 - tall / 2, y2: H / 2 + tall / 2 });
          stroke.style.strokeWidth = String(w);
          return [mine ? svg('line', { class: 'history__this', x1: x, x2: x, y1: 3, y2: H - 3 }) : null, stroke];
        }),
        svg('text', { class: 'field__tick', x: 0, y: H + 14 }, dayLabel(new Date(a).toISOString())),
        svg('text', { class: 'field__tick', x: '100%', y: H + 14, 'text-anchor': 'end' }, 'now'))));
}
